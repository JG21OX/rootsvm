// RootSVM Mint Audit Report renderer for the Live Auditor (SPL Token and Token-2022 mints).

function esc(v) {
  return String(v == null ? "" : v)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function copyBtn(value, label) {
  return (
    '<button type="button" class="copy" data-copy="' +
    esc(value) +
    '" aria-label="Copy ' +
    esc(label || "value") +
    '">Copy</button>'
  );
}

function addr(value, label) {
  if (!value) return '<span class="muted">—</span>';
  return '<span class="val"><code title="' + esc(value) + '">' + esc(value) + "</code>" + copyBtn(value, label) + "</span>";
}

export function clusterOf(d) {
  return d && d.cluster === "devnet" ? "devnet" : "mainnet";
}

export function clusterQuery(cluster) {
  return cluster === "devnet" ? "?cluster=devnet" : "";
}

export function explorerUrl(address, cluster) {
  return "https://explorer.solana.com/address/" + encodeURIComponent(address) + clusterQuery(cluster);
}

export function explorerLink(address, cluster) {
  return (
    '<a class="btn-secondary explorer-link" href="' +
    explorerUrl(address, cluster) +
    '" target="_blank" rel="noopener noreferrer">Open in Solana Explorer ↗</a>'
  );
}

export function clusterBanner(cluster) {
  if (cluster !== "devnet") return "";
  return (
    '<div class="cluster-banner" role="note"><span class="cluster-badge">DEVNET</span>' +
    "<span>Solana Devnet report. This account was read from Devnet and does not represent Mainnet state.</span></div>"
  );
}

export function clusterPill(cluster) {
  return cluster === "devnet" ? '<span class="pill cluster-pill-devnet">DEVNET</span>' : "";
}

function safeHref(u) {
  return typeof u === "string" && /^https:\/\//i.test(u) ? u : null;
}

function authorityBadge(key) {
  return key
    ? '<span class="pill pq-exposed">Active (Ed25519)</span>'
    : '<span class="pill pq-ready">Revoked</span>';
}

function authorityRow(role, key, note, extra) {
  return (
    "<tr><td>" +
    esc(role) +
    (note ? '<div class="muted small">' + esc(note) + "</div>" : "") +
    "</td><td>" +
    authorityBadge(key) +
    (extra || "") +
    "</td><td>" +
    (key ? addr(key, role) : '<span class="muted">None</span>') +
    "</td></tr>"
  );
}

function authorityTable(rows) {
  return (
    '<div class="table-wrap mint-table-wrap"><table class="mint-table"><thead><tr><th scope="col">Authority</th><th scope="col">Status</th><th scope="col">Key</th></tr></thead><tbody>' +
    rows.join("") +
    "</tbody></table></div>"
  );
}

function keyOrNone(k) {
  return k ? addr(k, "extension authority") : '<span class="muted">None</span>';
}


function reportDrawer(title, meta, body) {
  if (!body) return "";
  return (
    '<details class="report-drawer"><summary><span class="drawer-title">' +
    title +
    "</span>" +
    (meta ? '<span class="drawer-meta">' + meta + "</span>" : "") +
    '</summary><div class="drawer-body">' +
    body +
    "</div></details>"
  );
}


function mintAuthoritySummary(d) {
  return "Mint " + (d.mint_authority ? "active" : "revoked") + " · Freeze " + (d.freeze_authority ? "active" : "revoked");
}

function extensionDetails(e) {
  const kv = [];
  const put = (k, v) => kv.push("<dt>" + esc(k) + "</dt><dd>" + v + "</dd>");
  switch (e.type) {
    case 1:
      put("Config authority", keyOrNone(e.transfer_fee_config_authority));
      put("Withdraw withheld authority", keyOrNone(e.withdraw_withheld_authority));
      put("Transfer fee", esc(e.transfer_fee_basis_points) + " bps (newer), " + esc(e.older_transfer_fee && e.older_transfer_fee.transfer_fee_basis_points) + " bps (older)");
      put("Maximum fee", esc(e.newer_transfer_fee && e.newer_transfer_fee.maximum_fee) + " raw units");
      put("Withheld amount", esc(e.withheld_amount) + " raw units");
      break;
    case 3:
      put("Close authority", keyOrNone(e.close_authority));
      break;
    case 4:
      put("Authority", keyOrNone(e.authority));
      put("Auto-approve new accounts", e.auto_approve_new_accounts ? "Yes" : "No");
      put("Auditor ElGamal key", e.auditor_elgamal_pubkey ? "<code>" + esc(e.auditor_elgamal_pubkey) + "</code>" : '<span class="muted">None</span>');
      break;
    case 6:
      put("Default state", esc(e.state_name));
      break;
    case 10:
      put("Rate authority", keyOrNone(e.rate_authority));
      put("Current rate", esc(e.current_rate) + " bps");
      put("Pre-update average rate", esc(e.pre_update_average_rate) + " bps");
      break;
    case 12:
      put("Permanent delegate", keyOrNone(e.delegate));
      if (e.delegate) put("Risk", '<span class="pill pq-ecc">High-risk control</span> <span class="small">The delegate can transfer or burn tokens from any holder account.</span>');
      break;
    case 14:
      put("Authority", keyOrNone(e.authority));
      put("Hook program", keyOrNone(e.program_id));
      break;
    case 16:
      put("Authority", keyOrNone(e.authority));
      put("Withdraw withheld ElGamal key", "<code>" + esc(e.withdraw_withheld_authority_elgamal_pubkey) + "</code>");
      put("Harvest to mint", e.harvest_to_mint_enabled ? "Enabled" : "Disabled");
      break;
    case 18:
      put("Authority", keyOrNone(e.authority));
      put("Metadata address", keyOrNone(e.metadata_address));
      break;
    case 19:
      put("Update authority", keyOrNone(e.update_authority));
      put("Name", esc(e.token_name));
      put("Symbol", esc(e.token_symbol));
      put("URI", safeHref(e.uri) ? '<a href="' + esc(e.uri) + '" target="_blank" rel="noopener noreferrer">' + esc(e.uri) + "</a>" : esc(e.uri || "—"));
      if (e.additional_metadata && e.additional_metadata.length) {
        put("Additional metadata", e.additional_metadata.map((m) => esc(m.key) + ": " + esc(m.value)).join("<br>"));
      }
      break;
    case 20:
      put("Authority", keyOrNone(e.authority));
      put("Group address", keyOrNone(e.group_address));
      break;
    case 22:
      put("Authority", keyOrNone(e.authority));
      put("Member address", keyOrNone(e.member_address));
      break;
    case 25:
      put("Authority", keyOrNone(e.authority));
      put("Multiplier", esc(e.multiplier));
      put("New multiplier", esc(e.new_multiplier));
      break;
    case 26:
      put("Authority", keyOrNone(e.authority));
      put("Paused", e.paused ? '<span class="pill pq-ecc">Paused</span>' : '<span class="pill pq-ready">Not paused</span>');
      break;
    default:
      put("Data length", esc(e.length) + " bytes");
  }
  if (e.truncated) put("Warning", "Extension entry is truncated.");
  return '<dl class="kv">' + kv.join("") + "</dl>";
}

function pqPill(status) {
  return status === "pq_ready"
    ? '<span class="pill pq-ready">PQ Ready</span>'
    : '<span class="pill pq-exposed">Authority Exposed</span>';
}

const NATIVE_SOL_MINT = "So11111111111111111111111111111111111111112";
let mintSnapshotCache = null;
let mintSnapshotPending = null;
let sharedMintSnapshotUsed = false;

function hasSupplyValue(v) {
  return v !== null && v !== undefined && v !== "";
}

function liveNativeSupply(d) {
  if (!d) return null;
  if (d.native_supply) {
    if (hasSupplyValue(d.supply_ui)) return d.supply_ui;
    if (hasSupplyValue(d.native_supply.total_ui)) return d.native_supply.total_ui;
  }
  return hasSupplyValue(d.native_supply_ui) ? d.native_supply_ui : null;
}

export function needsNativeSolSnapshot(d) {
  if (!d || d.is_native_mint !== true) return false;
  const cluster = d.cluster;
  if (cluster != null && cluster !== "" && cluster !== "mainnet" && cluster !== "solana-mainnet") return false;
  if (d.mint && d.mint !== NATIVE_SOL_MINT) return false;
  return !d.native_supply && liveNativeSupply(d) === null;
}

function parseNativeSolSnapshot(snapshot) {
  if (!snapshot || typeof snapshot !== "object" || !Array.isArray(snapshot.mints)) return null;
  if (snapshot.cluster !== "solana-mainnet" && snapshot.cluster !== "mainnet") return null;
  const entry = snapshot.mints.find((m) => m && m.address === NATIVE_SOL_MINT);
  if (!entry || !entry.native_supply) return null;
  const ns = entry.native_supply;

  let amount = null;
  let exact = "";
  let lamports = null;
  if (ns.total_lamports != null && /^\d+$/.test(String(ns.total_lamports))) {
    lamports = BigInt(ns.total_lamports);
  } else {
    const text = String(ns.total_ui ?? "").replace(/,/g, "");
    const match = text.match(/^(\d+)(?:\.(\d{1,9}))?$/);
    if (match) lamports = BigInt(match[1]) * 1000000000n + BigInt((match[2] || "").padEnd(9, "0"));
  }
  if (lamports === null) return null;

  const whole = lamports / 1000000000n;
  const fraction = String(lamports % 1000000000n).padStart(9, "0");
  exact = whole.toLocaleString("en-US") + "." + fraction;
  const cents = (lamports + 5000000n) / 10000000n;
  amount = (cents / 100n).toLocaleString("en-US") + "." + String(cents % 100n).padStart(2, "0");

  const candidates = [snapshot.generated_at, snapshot.audited_at, entry.audited_at];
  let timestamp = "";
  for (const candidate of candidates) {
    const value = candidate && typeof candidate === "object" ? candidate.utc || candidate.local : candidate;
    if (typeof value === "string" && value && Number.isFinite(Date.parse(value))) {
      timestamp = value;
      break;
    }
  }
  if (!timestamp) return null;

  const date = new Date(timestamp);
  const day = new Intl.DateTimeFormat("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
    timeZone: "UTC",
  }).format(date);
  const iso = date.toISOString().replace(/\.000Z$/, "Z");
  const time = iso.slice(11, 16) + " UTC";
  const slot = ns.slot ?? entry.rpc_slot;

  return { amount: amount + " SOL", exact: exact + " SOL", timestamp: iso, day, time, slot };
}

export async function loadNativeSolSnapshot(d) {
  if (!needsNativeSolSnapshot(d)) return null;
  if (mintSnapshotCache) return mintSnapshotCache;
  if (mintSnapshotPending) return mintSnapshotPending;

  mintSnapshotPending = (async () => {
    const controller = new AbortController();
    let timer;
    const timeout = new Promise((resolve) => {
      timer = setTimeout(() => {
        controller.abort();
        resolve(null);
      }, 3000);
    });
    const load = (async () => {
      try {
        const shared = typeof window !== "undefined" ? window.RootSVMMintsSnapshot : null;
        if (shared && !sharedMintSnapshotUsed) {
          sharedMintSnapshotUsed = true;
          const value = await shared;
          return parseNativeSolSnapshot(value) ? value : null;
        }
        const response = await fetch("/data/mints.json", { cache: "no-cache", signal: controller.signal });
        if (!response.ok) return null;
        const value = await response.json();
        return parseNativeSolSnapshot(value) ? value : null;
      } catch {
        return null;
      }
    })();
    try {
      const value = await Promise.race([load, timeout]);
      if (value) mintSnapshotCache = value;
      return value;
    } finally {
      clearTimeout(timer);
      mintSnapshotPending = null;
    }
  })();
  return mintSnapshotPending;
}

function supplyCard(d, snapshot) {
  const label = d.is_native_mint ? "Native Supply" : "Supply";
  let value = esc(d.supply_ui) + (d.symbol ? " " + esc(d.symbol) : "");
  let sub = "Raw: " + esc(d.supply_raw) + " · " + esc(d.decimals) + " decimals";
  if (d.is_native_mint) {
    sub = esc(d.supply_note || "Native SOL total supply (uncapped; SPL wrapped mint account holds 0)") + " · " + esc(d.decimals) + " decimals";
    if (snapshot) {
      value = esc(snapshot.amount);
      sub =
        "Native SOL · snapshot <time datetime=\"" + esc(snapshot.timestamp) + "\">" + esc(snapshot.day) + ", " + esc(snapshot.time) + "</time>" +
        " (live RPC unavailable · uncapped)";
    } else if (d.native_supply || liveNativeSupply(d) !== null) {
      if (!d.native_supply) value = esc(d.native_supply_ui) + " SOL";
      sub = "Live native SOL · uncapped · " + esc(d.decimals) + " decimals";
    } else {
      value = "Native SOL (uncapped)";
    }
  }
  return '<div class="wb-stat"><div class="s-label">' + label + '</div><div class="s-val">' + value + '</div><div class="s-sub' + (snapshot ? " snapshot-supply-sub" : "") + '">' + sub + "</div></div>";
}

function snapshotSupplyDetails(snapshot) {
  if (!snapshot) return "";
  return reportDrawer(
    "Supply details",
    esc("Snapshot " + snapshot.day),
    '<dl class="kv">' +
      "<dt>Snapshot supply</dt><dd>" + esc(snapshot.exact) + "</dd>" +
      "<dt>Snapshot time</dt><dd><time datetime=\"" + esc(snapshot.timestamp) + "\">" + esc(snapshot.day) + ", " + esc(snapshot.time) + "</time></dd>" +
      (snapshot.slot != null ? "<dt>Snapshot slot</dt><dd>" + esc(Number.isSafeInteger(Number(snapshot.slot)) ? Number(snapshot.slot).toLocaleString("en-US") : snapshot.slot) + "</dd>" : "") +
      "<dt>Source</dt><dd>RootSVM Mainnet token registry. Live native SOL supply was unavailable from RPC; this is a recorded snapshot, not a live value. Native SOL supply is uncapped, and the SPL wrapped mint account holds 0.</dd>" +
    "</dl>"
  );
}

export function renderMintReport(d, mintSnapshot = null) {
  const cluster = clusterOf(d);
  const snapshot = needsNativeSolSnapshot(d) ? parseNativeSolSnapshot(mintSnapshot) : null;
  const shareUrl = window.location.origin + "/mint/" + d.mint + clusterQuery(cluster);
  const exts = d.extensions || [];
  const md = d.metaplex_metadata;
  const pq = d.post_quantum || {};
  const t22 = d.token_program === "Token-2022";
  const inline = exts.find((e) => e.type === 19) || null;

  const rows = [
    authorityRow("Mint authority", d.mint_authority, "Can mint new supply."),
    authorityRow("Freeze authority", d.freeze_authority, "Can freeze or thaw token accounts of this mint."),
  ];
  if (inline) {
    rows.push(authorityRow("Metadata update authority (Token-2022)", inline.update_authority, "Can update the inline Token-2022 metadata."));
  }
  if (md) {
    rows.push(
      authorityRow(
        "Metadata update authority (Metaplex)",
        md.is_mutable ? md.update_authority : null,
        md.is_mutable ? "Can update the Metaplex metadata while it is mutable." : "Metadata is immutable; the update authority can no longer change it.",
        ' <span class="pill ' + (md.is_mutable ? "pq-exposed" : "pq-ready") + '">' + (md.is_mutable ? "Mutable" : "Immutable") + "</span>"
      )
    );
    if (!md.is_mutable && md.update_authority) {
      // show the recorded key for reference
    }
  }
  for (const e of exts) {
    if (e.type === 12) rows.push(authorityRow("Permanent delegate", e.delegate, "Can transfer or burn tokens from any holder account."));
    if (e.type === 3) rows.push(authorityRow("Mint close authority", e.close_authority, "Can close the mint when supply is zero."));
    if (e.type === 14) rows.push(authorityRow("Transfer hook authority", e.authority, e.program_id ? "Hook program: " + e.program_id : "No hook program is currently set."));
    if (e.type === 1) {
      rows.push(authorityRow("Transfer fee config authority", e.transfer_fee_config_authority, "Can change the transfer fee (" + e.transfer_fee_basis_points + " bps currently)."));
      rows.push(authorityRow("Transfer fee withdraw authority", e.withdraw_withheld_authority, "Can withdraw withheld transfer fees."));
    }
    if (e.type === 4) rows.push(authorityRow("Confidential transfer authority", e.authority, "Controls confidential transfer configuration."));
    if (e.type === 16) rows.push(authorityRow("Confidential transfer fee authority", e.authority, "Controls confidential transfer fee configuration."));
    if (e.type === 18) rows.push(authorityRow("Metadata pointer authority", e.authority, "Can change the metadata account referenced by the mint."));
    if (e.type === 10) rows.push(authorityRow("Interest rate authority", e.rate_authority, "Can change the interest rate."));
    if (e.type === 20) rows.push(authorityRow("Group pointer authority", e.authority, "Can change the token group address."));
    if (e.type === 22) rows.push(authorityRow("Group member pointer authority", e.authority, "Can change the group member address."));
    if (e.type === 25) rows.push(authorityRow("Scaled UI amount authority", e.authority, "Can change the display multiplier."));
    if (e.type === 26) rows.push(authorityRow("Pause authority", e.authority, e.paused ? "The mint is currently paused." : "Can pause or resume the mint."));
  }

  const title = d.is_native_mint
    ? 'Solana <span class="muted">(SOL)</span>'
    : d.name || d.symbol ? esc(d.name || "") + (d.symbol ? ' <span class="muted">(' + esc(d.symbol) + ")</span>" : "") : '<span class="muted">No metadata name</span>';
  const uriHref = safeHref(d.uri);

  const extInner = exts.length
    ? '<div class="mint-ext-grid">' +
      '<div class="mint-ext-grid">' +
      exts
        .map(
          (e) =>
            '<div class="mint-ext' + (e.type === 12 && e.delegate ? " mint-ext-risk" : "") + '"><div class="mint-ext-head"><strong>' +
            esc(e.name) +
            '</strong> <span class="muted small">type ' +
            esc(e.type) +
            " · " +
            esc(e.length) +
            " bytes</span></div>" +
            extensionDetails(e) +
            "</div>"
        )
        .join("") +
      "</div>"
    : "";
  const extHtml = exts.length
    ? reportDrawer("Token-2022 extensions (" + exts.length + ")", exts.map((e) => esc(e.name)).slice(0, 3).join(" · ") + (exts.length > 3 ? " · …" : ""), extInner)
    : t22
    ? '<p class="muted small report-inline-note">Token-2022 Extensions (0) · this mint has no extensions.</p>'
    : "";

  const metaInner = md
    ? '<dl class="kv">' +
      "<dt>Metadata account</dt><dd>" + addr(md.address, "metadata account") + "</dd>" +
      "<dt>Name / symbol</dt><dd>" + esc(md.name) + " / " + esc(md.symbol) + "</dd>" +
      "<dt>URI</dt><dd>" + (safeHref(md.uri) ? '<a href="' + esc(md.uri) + '" target="_blank" rel="noopener noreferrer">' + esc(md.uri) + "</a>" : esc(md.uri || "—")) + "</dd>" +
      "<dt>Update authority</dt><dd>" + addr(md.update_authority, "metadata update authority") + "</dd>" +
      "<dt>Mutability</dt><dd>" + (md.is_mutable ? '<span class="pill pq-exposed">Mutable</span>' : '<span class="pill pq-ready">Immutable</span>') + "</dd>" +
      "</dl>"
    : "";
  const metaHtml = md
    ? reportDrawer("Metadata details", esc(md.name || "") + (md.symbol ? " · " + esc(md.symbol) : "") + " · " + (md.is_mutable ? "mutable" : "immutable"), metaInner)
    : d.metadata_note && !inline
    ? reportDrawer("Metadata details", "none", '<p class="muted small">' + esc(d.metadata_note) + "</p>")
    : "";

  const active = pq.active_authorities || [];
  const flags = pq.flags || [];
  const tp = pq.token_program;
  const pqHtml =
    '<div class="pq-panel mint-pq"><h3 class="wb-subhead">Post-quantum authority posture</h3>' +
    '<div class="live-badges">' +
    pqPill(pq.status) +
    (pq.authority_posture === "immutable_authorities" ? '<span class="pill pq-ready">Immutable authorities</span>' : "") +
    (pq.authority_posture === "off_curve_authority_active" ? '<span class="pill p-warn">Off-curve PDA authority</span>' : "") +
    (pq.authority_posture === "ed25519_authority_active" ? '<span class="pill pq-exposed">Ed25519 authority active</span>' : "") +
    (pq.confidential_transfer ? '<span class="pill pq-ecc">Confidential Transfer (ZK ElGamal)</span>' : "") +
    "</div>" +
    (active.length
      ? reportDrawer(
          "Active authorities (" + active.length + ")",
          (pq.on_curve_authority_count || 0) + " Ed25519 · " + (pq.off_curve_authority_count || 0) + " off-curve",
          '<div class="table-wrap mint-table-wrap"><table class="mint-table"><thead><tr><th scope="col">Active authority</th><th scope="col">Type / Controller</th><th scope="col">Key</th><th scope="col">Post-quantum relevance</th></tr></thead><tbody>' +
            active
              .map((a) => {
                const kindPill = a.is_on_curve === false
                  ? '<span class="pill p-warn">Off-curve / PDA</span>' + (a.controller && a.controller.label ? '<div class="muted small">' + esc(a.controller.label) + "</div>" : "")
                  : '<span class="pill pq-exposed">On-curve Ed25519</span>';
                return "<tr><td>" + esc(a.role) + "</td><td>" + kindPill + "</td><td>" + addr(a.authority, a.role) + "</td><td>" + esc(a.note) + "</td></tr>";
              })
              .join("") +
            "</tbody></table></div>"
        )
      : "") +
    flags
      .filter((f) => f.flag !== "mint_authority_active")
      .map(
        (f) =>
          '<div class="pq-callout ' + (f.severity === "warning" ? "pq-callout-locked" : "") + '"><strong>' +
          esc(f.flag === "confidential_transfer" ? "Confidential Transfer" : f.flag === "permanent_delegate" ? "Permanent Delegate" : f.flag === "paused" ? "Paused" : f.flag === "default_account_state_frozen" ? "Frozen by default" : f.flag) +
          ".</strong> " +
          esc(f.note) +
          "</div>"
      )
      .join("") +
    '<p class="muted small pq-note">' + esc(pq.summary || "") + "</p>" +
    (tp
      ? '<p class="small mint-program-note"><strong>Underlying token program (supply-chain posture):</strong> <a href="/program/' +
        esc(tp.program_id) +
        clusterQuery(cluster) +
        '" data-live-program="' +
        esc(tp.program_id) +
        '">' +
        esc(tp.name) +
        " (" +
        esc(tp.program_id) +
        ")</a> " +
        (tp.registry_status === "pq_ready" ? '<span class="pill pq-ready">pq_ready</span>' : '<span class="pill pq-ecc">ecc_bytecode</span>') +
        (tp.upgrade_authority_posture === "immutable"
          ? ' <span class="pill p-ok">Immutable program</span>'
          : tp.upgrade_authority_posture === "pda_or_off_curve_authority"
          ? ' <span class="pill p-warn">Off-curve upgrade authority' +
            (tp.upgrade_authority && tp.upgrade_authority.controller && tp.upgrade_authority.controller.label
              ? " · " + esc(tp.upgrade_authority.controller.label)
              : "") +
            "</span>"
          : tp.upgrade_authority_posture === "ed25519_upgradeable"
          ? ' <span class="pill pq-exposed">Ed25519 upgrade authority</span>'
          : "") +
        '<br><span class="muted">' +
        esc(tp.note) +
        "</span></p>"
      : "") +
    "</div>";

  return (
    clusterBanner(cluster) +
    '<div class="live-head mint-head">' +
    '<div class="live-title">' +
    '<div class="mint-name">' + title + "</div>" +
    "<div><code>" + esc(d.mint) + "</code> " + copyBtn(d.mint, "mint address") + "</div>" +
    '<div class="live-badges">' +
    clusterPill(cluster) +
    '<span class="pill p-info">Mint report</span>' +
    '<span class="pill ' + (t22 ? "pq-bn254" : "p-violet") + '">' + esc(d.token_program) + "</span>" +
    pqPill(pq.status) +
    (d.is_initialized ? "" : '<span class="pill pq-ecc">Not initialized</span>') +
    (exts.length ? '<span class="pill p-info">' + exts.length + " extensions</span>" : "") +
    "</div>" +
    "</div>" +
    '<div class="live-actions">' +
    '<a class="btn-secondary back-registry-btn" href="/#scorecard/tokens" data-registry-back="mints">← Back to Tokens</a>' +
    explorerLink(d.mint, cluster) +
    copyBtn(shareUrl, "shareable link").replace(">Copy<", ">Share Link<") +
    '<button type="button" class="btn-secondary reset-btn" id="live-close-btn" aria-label="Reset auditor">Reset</button>' +
    "</div>" +
    "</div>" +
    '<div class="wb-grid">' +
    '<div class="wb-stat"><div class="s-label">Token Standard</div><div class="s-val">' + esc(d.token_program) + '</div><div class="s-sub">' + esc(d.token_program_id) + "</div></div>" +
    supplyCard(d, snapshot) +
    '<div class="wb-stat"><div class="s-label">Metadata</div><div class="s-val">' + (d.metadata_source === "token-2022" ? "Token-2022 inline" : d.metadata_source === "metaplex" ? "Metaplex" : "None") + '</div><div class="s-sub">' + (uriHref ? '<a href="' + esc(uriHref) + '" target="_blank" rel="noopener noreferrer">Metadata URI ↗</a>' : esc(d.name || "No metadata")) + "</div></div>" +
    '<div class="wb-stat"><div class="s-label">Finalized Slot</div><div class="s-val">' + Number(d.rpc_slot || 0).toLocaleString("en-US") + '</div><div class="s-sub">Account data: ' + esc(d.data_length) + " bytes</div></div>" +
    "</div>" +
    snapshotSupplyDetails(snapshot) +
    reportDrawer(
      "Authorities (" + rows.length + ")",
      mintAuthoritySummary(d) + (rows.length > 2 ? " · " + (rows.length - 2) + (rows.length - 2 === 1 ? " extension authority" : " extension authorities") : ""),
      authorityTable(rows)
    ) +
    extHtml +
    metaHtml +
    pqHtml
  );
}

export function renderTokenAccountNotice(d) {
  const cluster = clusterOf(d);
  return (
    clusterBanner(cluster) +
    '<div class="wb-error mint-token-account">' +
    "<strong>This address is " + (d.token_program === "SPL Token" ? "an" : "a") + " " + esc(d.token_program || "token") + " token account, not a mint.</strong> " +
    "Token accounts hold a balance of one mint for one owner. RootSVM verifies the mint itself." +
    '<div class="mint-token-account-actions"><span>Mint: ' + addr(d.mint, "mint address") + "</span>" +
    '<button type="button" class="btn-primary" data-live-program="' + esc(d.mint) + '">Audit mint ' + esc(d.mint) + "</button>" +
    explorerLink(d.address || d.account, cluster) +
    "</div></div>"
  );
}
