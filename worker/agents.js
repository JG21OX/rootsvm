import { TOKEN_2022_PROGRAM, flaggedExtensionNames } from "./mint.js";
import { changesResponseBody } from "./watch.js";

export const VERDICT_NOTE = "Facts from on-chain data and public sources, not a safety rating.";
const MCP_BODY_LIMIT = 16 * 1024;
const PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18"];

const INPUT_SCHEMA = {
  type: "object",
  properties: {
    address: {
      type: "string",
      description: "Base58 Solana account address.",
    },
    cluster: {
      type: "string",
      enum: ["mainnet", "devnet"],
      default: "mainnet",
      description: "Solana cluster. Defaults to mainnet.",
    },
  },
  required: ["address"],
  additionalProperties: false,
};

const TOOLS = [
  {
    name: "audit_program",
    title: "Audit Solana program",
    description:
      "Get a Solana program's upgrade authority, verified-build status, proof chain summary, and syscall capabilities. " +
      VERDICT_NOTE,
  },
  {
    name: "audit_mint",
    title: "Audit Solana token mint",
    description:
      "Get a Solana token mint's token program, mint and freeze authorities, supply, decimals, and Token-2022 extensions. " +
      VERDICT_NOTE,
  },
  {
    name: "proof_chain",
    title: "Get program proof chain",
    description:
      "Get the full five-link proof chain for a Solana program, with evidence for each link. " + VERDICT_NOTE,
  },
].map((tool) => ({
  ...tool,
  inputSchema: INPUT_SCHEMA,
}));

const RECENT_CHANGES_TOOL = {
  name: "recent_changes",
  title: "List recent registry changes",
  description:
    "List recent changes to RootSVM mainnet registry programs and token mints: program upgrades, upgrade authority changes, " +
    "closed programs, and mint, freeze, and Token-2022 extension authority changes. " +
    VERDICT_NOTE,
  inputSchema: {
    type: "object",
    properties: {
      limit: {
        type: "integer",
        minimum: 1,
        maximum: 200,
        default: 50,
        description: "Maximum number of changes to return, newest first. Defaults to 50.",
      },
    },
    additionalProperties: false,
  },
};

TOOLS.push(RECENT_CHANGES_TOOL);
for (const tool of TOOLS) tool.annotations = { readOnlyHint: true, openWorldHint: true };

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function json(body, status = 200, extra = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extra,
    },
  });
}

export function isAgentPath(path) {
  return path === "/mcp" || path.startsWith("/api/v1/");
}

export function withAgentCors(response, path) {
  if (!isAgentPath(path)) return response;
  const headers = new Headers(response.headers);
  headers.set("Access-Control-Allow-Origin", "*");
  headers.set("Access-Control-Allow-Methods", path === "/mcp" ? "POST, OPTIONS" : "GET, OPTIONS");
  headers.set(
    "Access-Control-Allow-Headers",
    path === "/mcp" ? "Content-Type, Accept, MCP-Protocol-Version" : "Accept"
  );
  headers.set(
    "Access-Control-Expose-Headers",
    "Retry-After, X-RateLimit-Limit, X-RateLimit-Remaining, X-RootSVM-Cache"
  );
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

function common(address, cluster, kind, audit = null) {
  const found = kind === "program" || kind === "mint";
  return {
    schema_version: "1",
    address,
    cluster,
    kind,
    checked_slot: audit?.rpc_slot ?? null,
    checked_at: found ? audit.audited_at : null,
    report_url: found
      ? "https://rootsvm.com/" + kind + "/" + address + (cluster === "devnet" ? "?cluster=devnet" : "")
      : null,
    note: VERDICT_NOTE,
  };
}

export function buildVerdict(audit) {
  if (audit.kind === "program") {
    const address = audit.program_id;
    const authority = audit.upgrade_authority || {};
    const build = audit.verified_build?.status;
    const caps = audit.elf?.capabilities;
    return {
      ...common(address, audit.cluster, "program", audit),
      // An unknown upgrade status is not evidence that the program is immutable.
      upgradeable: authority.status !== "immutable",
      upgrade_authority: authority.authority ?? null,
      verified_build: build === "match" ? "matched" : build === "mismatch" ? "mismatch" : "unverified",
      proof_chain_summary: {
        total: audit.proof_chain.summary.total,
        proved: audit.proof_chain.summary.proved,
        checked: audit.proof_chain.summary.checked,
        not_checked: audit.proof_chain.summary.not_checked,
        broken: audit.proof_chain.summary.broken,
      },
      links: audit.proof_chain.links.map((link) => ({ id: link.id, status: link.status })),
      capabilities: caps
        ? {
            cpi_capable: Boolean(caps.cpi_capable),
            uses_panic: Boolean(caps.uses_panic),
            uses_crypto_syscalls: Boolean(caps.uses_crypto_syscalls),
            has_unknown_syscalls: (caps.unknown_syscalls || []).length > 0,
          }
        : null,
    };
  }

  const extensions = audit.extensions || [];
  return {
    ...common(audit.address, audit.cluster, "mint", audit),
    token_program: audit.token_program_id === TOKEN_2022_PROGRAM ? "token-2022" : "spl-token",
    mint_authority: audit.mint_authority ?? null,
    freeze_authority: audit.freeze_authority ?? null,
    supply: audit.supply_raw,
    decimals: audit.decimals,
    extensions: extensions.map((e) => e.name),
    flagged_extensions: flaggedExtensionNames(extensions),
  };
}

async function lookup(rawAddress, rawCluster, deps) {
  const address = typeof rawAddress === "string" ? rawAddress.trim() : null;
  const cluster = deps.parseCluster(rawCluster === undefined ? null : rawCluster);

  if (!cluster) {
    return {
      status: 400,
      body: { schema_version: "1", error: "Invalid cluster parameter. Use cluster=mainnet (default) or cluster=devnet." },
    };
  }
  if (!deps.isValidAddress(address)) {
    return {
      status: 400,
      body: {
        ...common(address, cluster, "invalid"),
        error: "Invalid Solana address: expected 32 to 44 Base58 characters decoding to 32 bytes.",
      },
    };
  }

  const result = await deps.loadAudit(address, cluster);
  if (result.status === 404) {
    return {
      status: 404,
      body: { ...common(address, cluster, "not_found"), error: result.body.error },
    };
  }
  if (result.status !== 200 || (result.body.kind !== "program" && result.body.kind !== "mint")) {
    return {
      status: result.status === 200 ? 422 : result.status,
      body: {
        schema_version: "1",
        error: result.body.error || "Account is not a supported program or token mint.",
      },
    };
  }
  return {
    status: 200,
    body: buildVerdict(result.body),
    audit: result.body,
    cache: result.cache,
  };
}

async function verdictResponse(url, deps) {
  for (const name of ["address", "cluster"]) {
    if (url.searchParams.getAll(name).length > 1) {
      return json({ schema_version: "1", error: "Specify the " + name + " parameter only once." }, 400);
    }
  }
  const rawCluster = url.searchParams.get("cluster");
  const result = await lookup(
    url.searchParams.get("address"),
    rawCluster === null ? undefined : rawCluster,
    deps
  );
  if (result.status !== 200) return json(result.body, result.status);
  const headers = { "Cache-Control": "public, max-age=60" };
  if (result.cache) headers["X-RootSVM-Cache"] = result.cache;
  return json(result.body, 200, headers);
}

function methodNotAllowed(allow, body) {
  return json(body, 405, { Allow: allow });
}

function rpcResult(id, result) {
  return json({ jsonrpc: "2.0", id, result });
}

function rpcError(id, code, message, status = 200) {
  const body = { jsonrpc: "2.0", error: { code, message } };
  if (id !== undefined) body.id = id;
  return json(body, status);
}

function toolError(id, message) {
  return rpcResult(id, {
    content: [{ type: "text", text: message }],
    isError: true,
  });
}

async function readLimitedBody(request) {
  const declared = request.headers.get("Content-Length");
  if (declared !== null && Number(declared) > MCP_BODY_LIMIT) return null;
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MCP_BODY_LIMIT) {
        await reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

function parseChangesLimit(raw, fallback, max) {
  if (raw === undefined || raw === null) return fallback;
  const n = typeof raw === "number" ? raw : /^[0-9]+$/.test(String(raw)) ? Number(raw) : NaN;
  if (!Number.isInteger(n) || n < 1 || n > max) return null;
  return n;
}

async function recentChangesTool(id, args, deps) {
  if (!isObject(args)) return toolError(id, "Arguments must be an object.");
  const extra = Object.keys(args).filter((key) => key !== "limit");
  if (extra.length) return toolError(id, "Unknown argument: " + extra.join(", ") + ".");
  if ("limit" in args && typeof args.limit !== "number") return toolError(id, "limit must be an integer from 1 to 200.");
  const limit = parseChangesLimit(args.limit, 50, 200);
  if (limit === null) return toolError(id, "limit must be an integer from 1 to 200.");
  const output = changesResponseBody(await deps.loadChanges(), limit);
  return rpcResult(id, {
    content: [{ type: "text", text: JSON.stringify(output) }],
    structuredContent: output,
    isError: false,
  });
}

async function changesResponse(url, deps) {
  if (url.searchParams.getAll("limit").length > 1) {
    return json({ schema_version: "1", error: "Specify the limit parameter only once." }, 400);
  }
  const raw = url.searchParams.get("limit");
  const limit = parseChangesLimit(raw === null ? undefined : raw, 100, 1000);
  if (limit === null) {
    return json({ schema_version: "1", error: "Invalid limit parameter. Use an integer from 1 to 1000." }, 400);
  }
  const body = changesResponseBody(await deps.loadChanges(), limit);
  return json(body, 200, { "Cache-Control": "public, max-age=300" });
}

async function callTool(id, params, deps) {
  if (typeof params.name !== "string") {
    return rpcError(id, -32602, "Invalid params: name must be a string.");
  }
  const tool = TOOLS.find((t) => t.name === params.name);
  if (!tool) return rpcError(id, -32602, "Unknown tool: " + params.name);
  if (tool === RECENT_CHANGES_TOOL) {
    return recentChangesTool(id, params.arguments === undefined ? {} : params.arguments, deps);
  }

  const args = params.arguments === undefined ? {} : params.arguments;
  if (!isObject(args)) return toolError(id, "Arguments must be an object with an address.");
  const extra = Object.keys(args).filter((key) => key !== "address" && key !== "cluster");
  if (extra.length) return toolError(id, "Unknown argument: " + extra.join(", ") + ".");
  if (typeof args.address !== "string") return toolError(id, "address must be a Base58 Solana address string.");
  if ("cluster" in args && args.cluster !== "mainnet" && args.cluster !== "devnet") {
    return toolError(id, "cluster must be mainnet or devnet.");
  }

  const result = await lookup(args.address, args.cluster, deps);
  if (result.status !== 200) return toolError(id, result.body.error);

  const expected = tool.name === "audit_mint" ? "mint" : "program";
  if (result.body.kind !== expected) {
    return toolError(
      id,
      "Address " + result.body.address + " is a " + result.body.kind + ", not a " + expected + "."
    );
  }
  const output = tool.name === "proof_chain" ? result.audit.proof_chain : result.body;
  return rpcResult(id, {
    content: [{ type: "text", text: JSON.stringify(output) }],
    structuredContent: output,
    isError: false,
  });
}

function validId(id) {
  return typeof id === "string" || (typeof id === "number" && Number.isInteger(id));
}

async function mcpResponse(request, deps) {
  if (request.method !== "POST") {
    return methodNotAllowed("POST, OPTIONS", {
      jsonrpc: "2.0",
      error: { code: -32600, message: "Method not allowed. Send MCP requests with POST." },
    });
  }

  const contentType = (request.headers.get("Content-Type") || "").split(";")[0].trim().toLowerCase();
  if (contentType !== "application/json") {
    return rpcError(undefined, -32600, "Content-Type must be application/json.", 415);
  }

  let text;
  try {
    text = await readLimitedBody(request);
  } catch {
    return rpcError(undefined, -32600, "Could not read the request body.", 400);
  }
  if (text === null) {
    return rpcError(undefined, -32600, "Request body exceeds " + MCP_BODY_LIMIT + " bytes.", 413);
  }

  let message;
  try {
    message = JSON.parse(text);
  } catch {
    return rpcError(undefined, -32700, "Parse error: invalid JSON.", 400);
  }
  if (Array.isArray(message)) {
    return rpcError(undefined, -32600, "Batch requests are not supported. Send one JSON-RPC message.", 400);
  }
  if (!isObject(message) || message.jsonrpc !== "2.0") {
    return rpcError(undefined, -32600, "Invalid Request: expected a JSON-RPC 2.0 object.", 400);
  }

  const hasId = Object.prototype.hasOwnProperty.call(message, "id");
  if (
    !("method" in message) &&
    hasId &&
    validId(message.id) &&
    (isObject(message.result) !== isObject(message.error))
  ) {
    return new Response(null, { status: 202, headers: { "Cache-Control": "no-store" } });
  }

  if (typeof message.method !== "string" || (hasId && !validId(message.id))) {
    return rpcError(undefined, -32600, "Invalid Request.", 400);
  }
  const id = hasId ? message.id : undefined;
  const params = message.params === undefined ? {} : message.params;
  if (!isObject(params)) {
    return rpcError(id, -32602, "Invalid params: params must be an object.", 400);
  }

  const version = request.headers.get("MCP-Protocol-Version");
  if (version !== null && message.method !== "initialize" && !PROTOCOL_VERSIONS.includes(version)) {
    return rpcError(
      id,
      -32600,
      "Unsupported MCP protocol version. Supported versions: " + PROTOCOL_VERSIONS.join(", ") + ".",
      400
    );
  }

  if (!hasId) {
    return new Response(null, { status: 202, headers: { "Cache-Control": "no-store" } });
  }

  switch (message.method) {
    case "initialize": {
      if (
        typeof params.protocolVersion !== "string" ||
        !isObject(params.capabilities) ||
        !isObject(params.clientInfo) ||
        typeof params.clientInfo.name !== "string" ||
        typeof params.clientInfo.version !== "string"
      ) {
        return rpcError(
          id,
          -32602,
          "Invalid params: initialize requires protocolVersion, capabilities, and clientInfo (name and version)."
        );
      }
      return rpcResult(id, {
        protocolVersion: PROTOCOL_VERSIONS.includes(params.protocolVersion)
          ? params.protocolVersion
          : PROTOCOL_VERSIONS[0],
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "rootsvm", version: "0.1.2" },
        instructions: VERDICT_NOTE,
      });
    }
    case "ping":
      return rpcResult(id, {});
    case "tools/list":
      if (params.cursor !== undefined && params.cursor !== null) {
        return rpcError(id, -32602, "Invalid params: unknown cursor.");
      }
      return rpcResult(id, { tools: TOOLS });
    case "tools/call":
      return callTool(id, params, deps);
    default:
      return rpcError(id, -32601, "Method not found: " + message.method);
  }
}

export async function agentResponse(request, url, deps) {
  const path = url.pathname;
  const isMcp = path === "/mcp";
  if (!isMcp && path !== "/api/v1/verdict" && path !== "/api/v1/changes") {
    return json({ schema_version: "1", error: "Not found." }, 404);
  }
  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: { "Access-Control-Max-Age": "86400", "Cache-Control": "no-store" },
    });
  }
  if (isMcp) return mcpResponse(request, deps);
  if (path === "/api/v1/changes") {
    if (request.method !== "GET") {
      return methodNotAllowed("GET, OPTIONS", { schema_version: "1", error: "Method not allowed" });
    }
    return changesResponse(url, deps);
  }
  if (request.method !== "GET") {
    return methodNotAllowed("GET, OPTIONS", { schema_version: "1", error: "Method not allowed" });
  }
  return verdictResponse(url, deps);
}
