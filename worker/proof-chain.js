// RootSVM five-link proof chain builder and cached Lean Client proof fetcher.

export const DEFAULT_LEAN_API_URL = "https://leanclient.app";
export const LEAN_CACHE_TTL_SECONDS = 900; // 15 minutes
export const LEAN_FETCH_TIMEOUT_MS = 5000;
const MEMORY_CACHE_MAX_ENTRIES = 512;

const memoryCache = new Map();

export function resetLeanCache() {
  memoryCache.clear();
}

function safeHttpsUrl(raw) {
  if (typeof raw !== "string") return null;
  const value = raw.trim();
  if (!/^https:\/\//i.test(value)) return null;
  try {
    const u = new URL(value);
    if (u.username || u.password) return null;
    return u.protocol === "https:" ? u.href : null;
  } catch {
    return null;
  }
}

function normalizeCluster(raw) {
  if (typeof raw !== "string") return null;
  const v = raw.trim().toLowerCase();
  if (v === "mainnet" || v === "mainnet-beta") return "mainnet";
  if (v === "devnet") return "devnet";
  return v || null;
}

function isHex64(s) {
  return typeof s === "string" && /^[0-9a-f]{64}$/i.test(s.trim());
}

function cleanStringList(arr) {
  if (!Array.isArray(arr)) return [];
  const out = [];
  for (const item of arr) {
    if (typeof item === "string" && item.trim()) out.push(item.trim());
  }
  return out;
}

function proofLevel(flags, subject) {
  const hasModelFlag = flags.some((f) => f.toUpperCase() === "MODEL_LEVEL");
  const subj = typeof subject === "string" ? subject.trim().toLowerCase() : "";
  if (hasModelFlag || subj === "model") return "model-level";
  if (subj === "source" || subj === "bytecode") return subj + "-level";
  return null;
}

function isAcceptedSubmission(sub) {
  if (!sub || typeof sub !== "object") return false;
  const status = typeof sub.status === "string" ? sub.status.trim().toLowerCase() : "";
  const verdict = typeof sub.verdict?.result === "string" ? sub.verdict.result.trim().toLowerCase() : "";
  return status === "accepted" || status === "paid" || verdict === "accepted";
}

function isAcceptedBounty(b) {
  if (!b || typeof b !== "object") return false;
  if (Array.isArray(b.submission_list)) {
    return b.submission_list.some(isAcceptedSubmission);
  }
  const state = typeof b.state === "string" ? b.state.trim().toLowerCase() : "";
  const closedHow = typeof b.closed?.how === "string" ? b.closed.how.trim().toLowerCase() : "";
  if (closedHow === "released") return true;
  if (state === "accepted" || state === "awarded" || state === "paid") return true;
  if (typeof b.winner === "string" && b.winner.trim() && state !== "open" && state !== "rejected") {
    return true;
  }
  return false;
}

export function extractAcceptedBountyProofs(bountiesPayload, programId, cluster = "mainnet", leanBase = DEFAULT_LEAN_API_URL) {
  const list = Array.isArray(bountiesPayload)
    ? bountiesPayload
    : Array.isArray(bountiesPayload?.bounties)
    ? bountiesPayload.bounties
    : [];
  const base = String(leanBase || DEFAULT_LEAN_API_URL).replace(/\/+$/, "");
  const targetCluster = normalizeCluster(cluster) || "mainnet";
  const proofs = [];

  for (const b of list) {
    if (!b || b.program_id !== programId) continue;
    const bountyCluster = normalizeCluster(b.statement?.cluster || b.cluster);
    if (bountyCluster && bountyCluster !== targetCluster) continue;
    if (!isAcceptedBounty(b)) continue;

    const address = typeof b.address === "string" ? b.address.trim() : "";
    const flags = cleanStringList(b.statement?.flags);
    const level = proofLevel(flags, b.statement?.subject);
    const title =
      (typeof b.statement?.title === "string" && b.statement.title.trim()) ||
      (typeof b.title === "string" && b.title.trim()) ||
      (address ? "Lean Client bounty " + address.slice(0, 8) : "Lean Client bounty proof");
    const url = address ? safeHttpsUrl(base + "/bounties/" + encodeURIComponent(address)) : null;
    const statementHash = isHex64(b.statement_hash) ? b.statement_hash.trim().toLowerCase() : null;

    proofs.push({
      title,
      source: "lean_bounty",
      bounty_address: address || null,
      url,
      statement_hash: statementHash,
      level,
      flags,
    });
  }

  return proofs;
}

export function extractAcceptedDirectoryProofs(
  programPayload,
  programId,
  cluster = "mainnet",
  leanBase = DEFAULT_LEAN_API_URL,
  seenStatementHashes = new Set()
) {
  const prog = programPayload && typeof programPayload === "object"
    ? (programPayload.program && typeof programPayload.program === "object" ? programPayload.program : programPayload)
    : null;
  if (!prog || prog.address !== programId) return [];

  const targetCluster = normalizeCluster(cluster) || "mainnet";
  const progCluster = normalizeCluster(prog.cluster);
  if (progCluster && progCluster !== targetCluster) return [];

  const freeProofs = Array.isArray(prog.free_proofs) ? prog.free_proofs : [];
  const base = String(leanBase || DEFAULT_LEAN_API_URL).replace(/\/+$/, "");
  const proofs = [];

  for (const fp of freeProofs) {
    if (!fp || typeof fp !== "object") continue;
    if (typeof fp.program === "string" && fp.program.trim() && fp.program.trim() !== programId) continue;

    const state = typeof fp.state === "string" ? fp.state.trim().toLowerCase() : "";
    const verdictResult = typeof fp.verdict?.result === "string" ? fp.verdict.result.trim().toLowerCase() : "";
    const accepted = state ? state === "accepted" : verdictResult === "accepted";
    if (!accepted) continue;

    const statementHash = isHex64(fp.statement_hash) ? fp.statement_hash.trim().toLowerCase() : null;
    if (statementHash && seenStatementHashes.has(statementHash)) continue;
    if (statementHash) seenStatementHashes.add(statementHash);

    const flags = cleanStringList(fp.flags);
    const level = proofLevel(flags, fp.subject);
    const title =
      (typeof fp.title === "string" && fp.title.trim()) ||
      (typeof fp.id === "string" && fp.id.trim() ? "Lean directory proof " + fp.id.trim().slice(0, 8) : "Lean directory proof");
    const url = safeHttpsUrl(base + "/directory");

    proofs.push({
      title,
      source: "lean_directory",
      bounty_address: null,
      url,
      statement_hash: statementHash,
      level,
      flags,
    });
  }

  return proofs;
}

function defaultEdgeCache() {
  return typeof caches !== "undefined" && caches && caches.default ? caches.default : null;
}

function memoryCacheGet(key, now) {
  const entry = memoryCache.get(key);
  if (!entry) return null;
  if (now - entry.at >= LEAN_CACHE_TTL_SECONDS * 1000) {
    memoryCache.delete(key);
    return null;
  }
  return entry.value;
}

function memoryCacheSet(key, value, now) {
  if (memoryCache.size >= MEMORY_CACHE_MAX_ENTRIES) {
    const oldest = memoryCache.keys().next().value;
    if (oldest !== undefined) memoryCache.delete(oldest);
  }
  memoryCache.set(key, { at: now, value });
}

async function fetchJsonCached(url, cacheKeyUrl, { fetchImpl = fetch, timeoutMs = LEAN_FETCH_TIMEOUT_MS, cache = defaultEdgeCache(), now = () => Date.now(), allow404 = false } = {}) {
  const ts = now();
  const memHit = memoryCacheGet(cacheKeyUrl, ts);
  if (memHit !== null) return memHit;

  const cacheReq = cache ? new Request(cacheKeyUrl, { method: "GET" }) : null;
  if (cache && cacheReq) {
    try {
      const hit = await cache.match(cacheReq);
      if (hit && hit.ok) {
        const parsed = await hit.json();
        memoryCacheSet(cacheKeyUrl, parsed, ts);
        return parsed;
      }
    } catch {
      // Cache read errors fall through to live fetch.
    }
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetchImpl(url, {
      headers: { Accept: "application/json" },
      signal: controller.signal,
    });
    if (allow404 && resp.status === 404) {
      const result = { ok: true, not_found: true, data: null };
      memoryCacheSet(cacheKeyUrl, result, ts);
      return result;
    }
    if (!resp.ok) {
      return { ok: false, error: url + " returned HTTP " + resp.status };
    }
    const data = await resp.json();
    const result = { ok: true, not_found: false, data };
    memoryCacheSet(cacheKeyUrl, result, ts);
    if (cache && cacheReq) {
      try {
        const cachedResp = new Response(JSON.stringify(result), {
          status: 200,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "public, max-age=" + LEAN_CACHE_TTL_SECONDS,
          },
        });
        await cache.put(cacheReq, cachedResp);
      } catch {
        // Non-fatal cache write failure.
      }
    }
    return result;
  } catch (err) {
    return { ok: false, error: "Lean Client lookup failed: " + String(err && err.message ? err.message : err) };
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchLeanProofsForProgram(
  programId,
  {
    leanBase = DEFAULT_LEAN_API_URL,
    cluster = "mainnet",
    fetchImpl = fetch,
    timeoutMs = LEAN_FETCH_TIMEOUT_MS,
    cache = defaultEdgeCache(),
    now = () => Date.now(),
  } = {}
) {
  const base = String(leanBase || DEFAULT_LEAN_API_URL).replace(/\/+$/, "");
  const bountiesUrl = base + "/api/bounties";
  const programUrl = base + "/api/programs/" + encodeURIComponent(programId);

  const [bountiesRes, programRes] = await Promise.all([
    fetchJsonCached(bountiesUrl, "https://rootsvm.com/__cache/lean/bounties?base=" + encodeURIComponent(base), {
      fetchImpl,
      timeoutMs,
      cache,
      now,
      allow404: false,
    }),
    fetchJsonCached(programUrl, "https://rootsvm.com/__cache/lean/program/" + encodeURIComponent(programId) + "?base=" + encodeURIComponent(base), {
      fetchImpl,
      timeoutMs,
      cache,
      now,
      allow404: true,
    }),
  ]);

  if (!bountiesRes.ok && !programRes.ok) {
    return {
      ok: false,
      proofs: [],
      error: bountiesRes.error || programRes.error || "Lean Client API unavailable.",
      sources: [bountiesUrl, programUrl],
    };
  }

  const bountyProofs = bountiesRes.ok
    ? extractAcceptedBountyProofs(bountiesRes.data, programId, cluster, base)
    : [];
  const seenStatements = new Set(bountyProofs.map((p) => p.statement_hash).filter(Boolean));
  const directoryProofs = programRes.ok && !programRes.not_found
    ? extractAcceptedDirectoryProofs(programRes.data, programId, cluster, base, seenStatements)
    : [];

  const proofs = [...bountyProofs, ...directoryProofs];

  // If the primary bounties endpoint failed and no directory proofs were found, report unavailable.
  if (!bountiesRes.ok && proofs.length === 0) {
    return {
      ok: false,
      proofs: [],
      error: bountiesRes.error || "Lean Client bounties API unavailable.",
      sources: [bountiesUrl],
    };
  }

  return {
    ok: true,
    proofs,
    error: bountiesRes.ok ? null : bountiesRes.error,
    sources: [bountiesUrl, programUrl],
  };
}

function extractCompilerToolchain(verifiedBuild) {
  if (!verifiedBuild || typeof verifiedBuild !== "object") return null;
  if (verifiedBuild.status !== "match" && verifiedBuild.status !== "mismatch") return null;
  const candidates = [
    verifiedBuild.toolchain,
    verifiedBuild.compiler,
    verifiedBuild.image,
    verifiedBuild.docker_image,
    verifiedBuild.base_image,
    verifiedBuild.osec?.toolchain,
    verifiedBuild.osec?.compiler,
    verifiedBuild.osec?.image,
    verifiedBuild.osec?.docker_image,
    verifiedBuild.osec?.base_image,
    verifiedBuild.osec?.solana_version,
  ];
  for (const c of candidates) {
    if (typeof c === "string" && c.trim()) return c.trim();
  }
  return null;
}

export function buildProofChain({
  programId,
  cluster = "mainnet",
  upgradeAuthority = null,
  verifiedBuild = null,
  leanProofs = null,
} = {}) {
  // 1. model_proof
  let modelProofLink;
  if (!leanProofs || leanProofs.ok === false) {
    modelProofLink = {
      id: "model_proof",
      label: "Model proof",
      status: "not_checked",
      summary: "Lean Client proof API unavailable.",
      evidence: {
        available: false,
        error: leanProofs?.error || "Lean Client proof lookup unavailable.",
        proofs: [],
      },
      links: [],
    };
  } else {
    const proofs = Array.isArray(leanProofs.proofs) ? leanProofs.proofs : [];
    if (proofs.length > 0) {
      const hasModelLevel = proofs.some((p) => p.level === "model-level");
      const bountyCount = proofs.filter((p) => p.source === "lean_bounty").length;
      const dirCount = proofs.filter((p) => p.source === "lean_directory").length;
      const parts = [];
      if (bountyCount > 0) parts.push(bountyCount + " bounty");
      if (dirCount > 0) parts.push(dirCount + " directory");
      const breakdown = parts.length > 1 ? " (" + parts.join(", ") + ")" : "";
      const levelNote = hasModelLevel ? ", model-level" : "";
      const links = [];
      const seenUrls = new Set();
      for (const p of proofs) {
        if (p.url && !seenUrls.has(p.url)) {
          seenUrls.add(p.url);
          links.push({ label: p.title, url: p.url });
        }
      }
      modelProofLink = {
        id: "model_proof",
        label: "Model proof",
        status: "proved",
        level: hasModelLevel ? "model-level" : null,
        summary:
          proofs.length +
          " accepted Lean Client " +
          (proofs.length === 1 ? "proof" : "proofs") +
          breakdown +
          levelNote +
          ".",
        evidence: {
          available: true,
          count: proofs.length,
          bounty_count: bountyCount,
          directory_count: dirCount,
          model_level: hasModelLevel,
          proofs,
        },
        links,
      };
    } else {
      modelProofLink = {
        id: "model_proof",
        label: "Model proof",
        status: "not_checked",
        summary: "No accepted Lean Client proofs found for this program.",
        evidence: {
          available: true,
          count: 0,
          bounty_count: 0,
          directory_count: 0,
          model_level: false,
          proofs: [],
        },
        links: [],
      };
    }
  }

  // 2. source_matches_model
  const sourceMatchesModelLink = {
    id: "source_matches_model",
    label: "Source matches model",
    status: "not_checked",
    summary: "No public mapping from source code to formal model is published.",
    evidence: {
      mapping_published: false,
    },
    links: [],
  };

  // 3. compiler
  const toolchain = extractCompilerToolchain(verifiedBuild);
  const compilerLink = toolchain
    ? {
        id: "compiler",
        label: "Compiler",
        status: "checked",
        summary: "Verified build names toolchain " + toolchain + " (compiler trusted, not formally verified).",
        evidence: {
          toolchain,
          verified: false,
        },
        links: [],
      }
    : {
        id: "compiler",
        label: "Compiler",
        status: "not_checked",
        summary: "Compiler trusted, not verified.",
        evidence: {
          toolchain: null,
          verified: false,
        },
        links: [],
      };

  // 4. bytecode_matches_source
  const vbStatus = verifiedBuild && typeof verifiedBuild.status === "string" ? verifiedBuild.status : "unverified";
  const repoUrl = verifiedBuild ? safeHttpsUrl(verifiedBuild.repo_url) : null;
  const vbLinks = repoUrl ? [{ label: "Verified source repo", url: repoUrl }] : [];
  let bytecodeLink;
  if (vbStatus === "match") {
    bytecodeLink = {
      id: "bytecode_matches_source",
      label: "Bytecode matches source",
      status: "checked",
      summary:
        "On-chain hash matches verified build" +
        (verifiedBuild.matched_digest ? " (" + verifiedBuild.matched_digest + ")" : "") +
        ".",
      evidence: {
        verified_build_status: "match",
        source: verifiedBuild.source || null,
        matched_digest: verifiedBuild.matched_digest || null,
        published_hash: verifiedBuild.published_hash || null,
        commit: verifiedBuild.commit || null,
      },
      links: vbLinks,
    };
  } else if (vbStatus === "mismatch") {
    bytecodeLink = {
      id: "bytecode_matches_source",
      label: "Bytecode matches source",
      status: "broken",
      summary: "Verified build exists, but its hash differs from on-chain ProgramData.",
      evidence: {
        verified_build_status: "mismatch",
        source: verifiedBuild.source || null,
        matched_digest: null,
        published_hash: verifiedBuild.published_hash || null,
        commit: verifiedBuild.commit || null,
      },
      links: vbLinks,
    };
  } else {
    const vbNote =
      vbStatus === "not_applicable"
        ? "Verified-build check is Mainnet only."
        : vbStatus === "unavailable"
        ? "Verified-build API unavailable."
        : "No verified build published for this program.";
    bytecodeLink = {
      id: "bytecode_matches_source",
      label: "Bytecode matches source",
      status: "not_checked",
      summary: vbNote,
      evidence: {
        verified_build_status: vbStatus,
        source: verifiedBuild?.source || null,
        matched_digest: null,
        published_hash: null,
        commit: verifiedBuild?.commit || null,
      },
      links: [],
    };
  }

  // 5. frozen
  const isImmutable = Boolean(upgradeAuthority && upgradeAuthority.status === "immutable");
  const authority = upgradeAuthority && typeof upgradeAuthority.authority === "string" && upgradeAuthority.authority.trim()
    ? upgradeAuthority.authority.trim()
    : null;
  const frozenLink = isImmutable
    ? {
        id: "frozen",
        label: "Frozen",
        status: "checked",
        summary: upgradeAuthority.note || "Upgrade authority is revoked; deployed bytecode is immutable.",
        evidence: {
          upgrade_status: "immutable",
          authority: null,
        },
        links: [],
      }
    : {
        id: "frozen",
        label: "Frozen",
        status: "broken",
        summary: authority
          ? "Upgradeable by " + authority + "; an upgrade can replace the code any proofs describe."
          : "Upgrade authority is not immutable; an upgrade can replace the code any proofs describe.",
        evidence: {
          upgrade_status: upgradeAuthority?.status || "unknown",
          authority,
          key_kind: upgradeAuthority?.key_kind || null,
        },
        links: [],
      };

  const links = [
    modelProofLink,
    sourceMatchesModelLink,
    compilerLink,
    bytecodeLink,
    frozenLink,
  ];

  const summary = {
    total: links.length,
    proved: 0,
    checked: 0,
    not_checked: 0,
    broken: 0,
  };
  for (const link of links) {
    if (link.status in summary) summary[link.status] += 1;
  }

  return {
    program_id: programId || null,
    cluster,
    links,
    summary,
    note: "Shows what has been checked along the chain from formal proof to deployed bytecode, not a safety rating.",
  };
}
