// RootSVM Verification Workbench — Live Program & Mint Auditor, Client-Side ELF Inspector, and .rsvm WASM Playground.
import { analyzeElf, classifyPostQuantum, decodeBase64, isValidSolanaPubkey, matchDigest } from "/sbpf.js";
import {
  clusterBanner,
  clusterOf,
  clusterPill,
  clusterQuery,
  explorerLink,
  loadNativeSolSnapshot,
  renderMintReport,
  renderTokenAccountNotice,
} from "/mint-report.js";

const PRESETS = {
  vault: `// Minimal verified vault program in the RootSVM language (.rsvm).
program vault_v1 {
  sbpf v3;
  syscalls { sol_log_ }

  account Vault {
    authority: pubkey,
    balance: u64,
    max_balance: u64,
    invariant balance <= max_balance
  }

  instruction deposit(
    signer authority: Account,
    mut vault: Account<Vault, owner = self>,
    amount: u64,
  ) -> Result<(), u64>
    requires authority.key == vault.authority
    requires amount > 0
    requires vault.balance + amount <= vault.max_balance
    ensures  vault.balance == old(vault.balance) + amount
  {
    vault.balance = checked_add(vault.balance, amount) else fail 1;
    log("deposit");
    ok
  }

  instruction withdraw(
    signer authority: Account,
    mut vault: Account<Vault, owner = self>,
    amount: u64,
  ) -> Result<(), u64>
    requires authority.key == vault.authority
    requires amount > 0 && amount <= vault.balance
    ensures  vault.balance == old(vault.balance) - amount
  {
    vault.balance = checked_sub(vault.balance, amount) else fail 2;
    log("withdraw");
    ok
  }
}
`,
  pq_vault: `// Post-quantum-safe vault program in the RootSVM language (.rsvm).
// The pq_safe directive rejects elliptic-curve syscalls and emits a Lean 4 pq_safe theorem.
program pq_vault_v1 {
  sbpf v3;
  pq_safe;
  syscalls { sol_log_ }

  account Vault {
    authority: pubkey,
    balance: u64,
    max_balance: u64,
    invariant balance <= max_balance
  }

  instruction deposit(
    signer authority: Account,
    mut vault: Account<Vault, owner = self>,
    amount: u64,
  ) -> Result<(), u64>
    requires authority.key == vault.authority
    requires amount > 0
    requires vault.balance + amount <= vault.max_balance
    ensures  vault.balance == old(vault.balance) + amount
  {
    vault.balance = checked_add(vault.balance, amount) else fail 1;
    log("deposit");
    ok
  }

  instruction withdraw(
    signer authority: Account,
    mut vault: Account<Vault, owner = self>,
    amount: u64,
  ) -> Result<(), u64>
    requires authority.key == vault.authority
    requires amount > 0 && amount <= vault.balance
    ensures  vault.balance == old(vault.balance) - amount
  {
    vault.balance = checked_sub(vault.balance, amount) else fail 2;
    log("withdraw");
    ok
  }
}
`,
  missing_owner: `// Error demo: mutating an account without 'owner = self' is rejected at compile time.
program unsafe_vault {
  sbpf v3;
  syscalls { sol_log_ }

  account Vault {
    authority: pubkey,
    balance: u64,
    invariant balance >= 0
  }

  instruction withdraw(
    signer authority: Account,
    mut vault: Account<Vault>,
    amount: u64,
  ) -> Result<(), u64>
    requires authority.key == vault.authority
  {
    vault.balance = checked_sub(vault.balance, amount) else fail 1;
    ok
  }
}
`,
  panic_syscall: `// Error demo: panic/abort syscalls are forbidden in RootSVM programs.
program forbidden_panic {
  sbpf v3;
  syscalls { sol_panic_ }

  instruction ping(signer authority: Account) -> Result<(), u64> {
    ok
  }
}
`,
};

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8");

function esc(v) {
  return String(v == null ? "" : v)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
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

function fmtInt(n) {
  return Number(n || 0).toLocaleString("en-US");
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

function catClass(category) {
  const c = String(category || "unknown").toLowerCase();
  return "cat-tag cat-" + c;
}

function renderSyscallTable(syscalls) {
  if (!syscalls || syscalls.length === 0) {
    return '<p class="muted small">Zero external syscalls detected in this binary.</p>';
  }
  const rows = syscalls
    .map(
      (s) =>
        "<tr>" +
        "<td>" +
        esc(s.name || "(unknown)") +
        "</td>" +
        "<td>" +
        esc(s.hash) +
        "</td>" +
        '<td><span class="' +
        catClass(s.category) +
        '">' +
        esc(s.category) +
        "</span></td>" +
        "<td>" +
        fmtInt(s.call_sites) +
        "</td>" +
        "<td>" +
        (s.in_dynsym ? "yes" : "no") +
        "</td>" +
        "</tr>"
    )
    .join("");
  return (
    '<div class="table-wrap"><table class="wb-table"><thead><tr>' +
    "<th>Syscall</th><th>Murmur3 Hash</th><th>Category</th><th>Call Sites</th><th>Dynsym</th>" +
    "</tr></thead><tbody>" +
    rows +
    "</tbody></table></div>"
  );
}

function renderSectionsTable(sections) {
  if (!sections || sections.length === 0) return "";
  const rows = sections
    .map(
      (sec) =>
        "<tr>" +
        "<td>" +
        esc(sec.name || "(unnamed)") +
        "</td>" +
        "<td>" +
        esc(sec.sh_type_name) +
        "</td>" +
        "<td>0x" +
        Number(sec.addr || 0).toString(16) +
        "</td>" +
        "<td>" +
        fmtInt(sec.offset) +
        "</td>" +
        "<td>" +
        fmtInt(sec.size) +
        " B</td>" +
        "</tr>"
    )
    .join("");
  return (
    '<h3 class="wb-subhead">ELF Sections (' +
    sections.length +
    ")</h3>" +
    '<div class="table-wrap"><table class="wb-table"><thead><tr>' +
    "<th>Name</th><th>Type</th><th>VAddr</th><th>Offset</th><th>Size</th>" +
    "</tr></thead><tbody>" +
    rows +
    "</tbody></table></div>"
  );
}

function verifiedBuildPill(vb) {
  if (!vb) return '<span class="pill p-muted">Not checked</span>';
  if (vb.status === "match") {
    return '<span class="pill p-ok">Verified Match (' + esc(vb.matched_digest || "match") + ")</span>";
  }
  if (vb.status === "mismatch") {
    return '<span class="pill p-bad">Verified Mismatch</span>';
  }
  if (vb.status === "not_applicable") {
    return '<span class="pill p-muted">Verified Build: N/A (Mainnet only)</span>';
  }
  if (vb.status === "unverified") {
    return '<span class="pill p-muted">No verified build</span>';
  }
  return '<span class="pill p-warn">OtterSec unavailable</span>';
}

function authorityPill(ua) {
  if (!ua) return '<span class="pill p-muted">Unknown</span>';
  if (ua.status === "immutable") return '<span class="pill p-ok">Immutable</span>';
  if (ua.status === "upgradeable") {
    if (ua.key_kind === "off_curve_pda") {
      const ctrl = ua.controller && ua.controller.label ? " · " + ua.controller.label : "";
      return '<span class="pill p-warn">Off-curve / PDA' + esc(ctrl) + "</span>";
    }
    if (ua.key_kind === "on_curve_ed25519") {
      return '<span class="pill p-bad">Ed25519 key</span>';
    }
    return '<span class="pill p-warn">Upgradeable</span>';
  }
  return '<span class="pill p-muted">' + esc(ua.status) + "</span>";
}

function renderCapabilitiesBadges(cap) {
  if (!cap) return "";
  const items = [];
  items.push(
    cap.uses_panic
      ? '<span class="pill p-bad">Uses panic/abort</span>'
      : '<span class="pill p-ok">0 panic/abort</span>'
  );
  items.push(
    cap.cpi_capable
      ? '<span class="pill p-warn">CPI capable</span>'
      : '<span class="pill p-muted">No CPI</span>'
  );
  if (cap.uses_crypto_syscalls) {
    items.push('<span class="pill p-violet">Crypto syscalls</span>');
  }
  if (cap.unknown_syscalls && cap.unknown_syscalls.length > 0) {
    items.push(
      '<span class="pill p-bad">' + fmtInt(cap.unknown_syscalls.length) + " unknown syscall(s)</span>"
    );
  }
  return items.join(" ");
}

function pqSyscallList(names) {
  if (!names || !names.length) return '<span class="muted">none</span>';
  return names.map((n) => "<code>" + esc(n) + "</code>").join(", ");
}

function pqStatusPill(status) {
  if (status === "pq_ready") return '<span class="pill pq-ready">PQ Ready</span>';
  if (status === "upgrade_authority_exposed") return '<span class="pill pq-exposed">Authority Exposed</span>';
  if (status === "ecc_bytecode") return '<span class="pill pq-ecc">ECC Bytecode</span>';
  return '<span class="pill p-muted">' + esc(status || "not assessed") + "</span>";
}

function renderPostQuantumPanel(pq, opts = {}) {
  if (!pq) {
    return (
      '<h3 class="wb-subhead">Post-Quantum Readiness</h3>' +
      '<p class="muted small">Post-quantum readiness is not assessed because no sBPF ELF is available for this program.</p>'
    );
  }
  const posture =
    pq.upgrade_authority_posture === "immutable"
      ? "Immutable"
      : pq.upgrade_authority_posture === "ed25519_upgradeable"
      ? "On-curve Ed25519"
      : pq.upgrade_authority_posture === "pda_or_off_curve_authority"
      ? "Off-curve (PDA / multisig)"
      : pq.upgrade_authority_posture;
  const note =
    pq.status === "pq_ready"
      ? opts.localArtifact
        ? "No elliptic-curve syscall imports or embedded ECC/ZK program IDs. A standalone .so file carries no upgrade authority and is assessed as immutable."
        : "Immutable bytecode with no elliptic-curve syscall imports and no embedded ECC precompile or ZK ElGamal Proof program IDs. Does not cover caller Ed25519 signers, fee payers, or uninspected CPI targets."
      : pq.status === "ecc_bytecode"
      ? "The ELF contains quantum-vulnerable elliptic-curve verification."
      : pq.upgrade_authority_posture === "pda_or_off_curve_authority"
      ? "No elliptic-curve syscall imports or embedded ECC/ZK program IDs; the program is upgradeable by an off-curve authority (PDA, multisig, or governance account with no Ed25519 private key)."
      : "No elliptic-curve syscall imports or embedded ECC/ZK program IDs; the program remains upgradeable by an on-curve Ed25519 upgrade authority until revoked, moved to a PDA-controlled multisig or smart account, a typed-signer address, or covered by a PQ Key Registry registration once deployed.";
  return (
    '<h3 class="wb-subhead">Post-Quantum Readiness</h3>' +
    '<div class="wb-grid pq-panel">' +
    '<div class="wb-stat"><div class="s-label">Status</div><div class="s-val">' +
    pqStatusPill(pq.status) +
    (pq.immutable_ecc_locked ? ' <span class="pill pq-locked">Immutable ECC</span>' : "") +
    (pq.bn254_exposed ? ' <span class="pill pq-bn254">BN254</span>' : "") +
    '</div><div class="s-sub mono">' +
    esc(pq.status) +
    "</div></div>" +
    '<div class="wb-stat"><div class="s-label">Upgrade Authority Posture</div><div class="s-val">' +
    esc(posture) +
    '</div><div class="s-sub mono">' +
    esc(pq.upgrade_authority_posture) +
    "</div></div>" +
    '<div class="wb-stat"><div class="s-label">ECC Syscalls</div><div class="s-val pq-list">' +
    pqSyscallList(pq.ecc_syscalls) +
    '</div><div class="s-sub">Quantum-vulnerable elliptic-curve primitives</div></div>' +
    '<div class="wb-stat"><div class="s-label">ECC Precompiles</div><div class="s-val pq-list">' +
    pqSyscallList(pq.ecc_precompiles) +
    '</div><div class="s-sub">Ed25519SigVerify, KeccakSecp256k1, Secp256r1SigVerify</div></div>' +
    '<div class="wb-stat"><div class="s-label">ZK ElGamal Proof</div><div class="s-val">' +
    (pq.uses_zk_elgamal_proof
      ? '<span class="pill pq-ecc">Embedded</span>'
      : '<span class="pill p-muted">Not detected</span>') +
    '</div><div class="s-sub">ZkE1Gama1Proof… (Curve25519 / Ristretto255)</div></div>' +
    '<div class="wb-stat"><div class="s-label">Instructions Sysvar</div><div class="s-val">' +
    (pq.uses_instructions_sysvar
      ? '<span class="pill p-info">Referenced</span>'
      : '<span class="pill p-muted">Not detected</span>') +
    '</div><div class="s-sub">Informational signal (Sysvar1nstructions…)</div></div>' +
    '<div class="wb-stat"><div class="s-label">Hash / PQ Syscalls</div><div class="s-val pq-list">' +
    pqSyscallList(pq.hash_syscalls) +
    '</div><div class="s-sub">sol_keccak_p1600 (proposed), sol_sha256, sol_sha512, sol_keccak256, sol_blake3, sol_poseidon</div></div>' +
    '<div class="wb-stat"><div class="s-label">SIMD-0579 sol_keccak_p1600</div><div class="s-val">' +
    (pq.uses_keccak_p1600
      ? '<span class="pill p-ok">Imported</span>'
      : '<span class="pill p-muted">Not imported</span>') +
    '</div><div class="s-sub">Proposed (Idea, not yet active on mainnet)</div></div>' +
    '<div class="wb-stat"><div class="s-label">sol_sha512</div><div class="s-val">' +
    (pq.uses_sha512
      ? '<span class="pill p-ok">Imported</span>'
      : '<span class="pill p-muted">Not imported</span>') +
    '</div><div class="s-sub">Hash syscall used by Ed25519-PoKoS</div></div>' +
    "</div>" +
    '<p class="muted small pq-note">' +
    esc(pq.summary || note) +
    "</p>"
  );
}


function reportDrawer(title, meta, body, opts = {}) {
  if (!body) return "";
  return (
    '<details class="report-drawer"' +
    (opts.open ? " open" : "") +
    '><summary><span class="drawer-title">' +
    title +
    "</span>" +
    (meta ? '<span class="drawer-meta">' + meta + "</span>" : "") +
    '</summary><div class="drawer-body">' +
    body +
    "</div></details>"
  );
}

function pqSummaryLine(pq) {
  if (!pq) return "not assessed";
  const bits = [];
  if (pq.status === "pq_ready") bits.push("PQ Ready");
  else if (pq.status === "upgrade_authority_exposed") bits.push("Authority Exposed");
  else if (pq.status === "ecc_bytecode") bits.push("ECC Bytecode");
  else bits.push(pq.status || "not assessed");
  if (pq.immutable_ecc_locked) bits.push("Immutable ECC");
  if (pq.bn254_exposed) bits.push("BN254");
  return bits.join(" · ");
}

/* ---------- Workbench Tabs ---------- */
function switchTab(tabName) {
  const tabs = document.querySelectorAll("[data-wb-tab]");
  const panels = {
    auditor: document.getElementById("panel-auditor"),
    registry: document.getElementById("panel-registry"),
    inspector: document.getElementById("panel-inspector"),
    playground: document.getElementById("panel-playground"),
    methodology: document.getElementById("panel-methodology"),
  };
  if (!panels[tabName]) tabName = "auditor";
  tabs.forEach((btn) => {
    const active = btn.getAttribute("data-wb-tab") === tabName;
    btn.setAttribute("aria-selected", active ? "true" : "false");
    btn.tabIndex = active ? 0 : -1;
  });
  document.body.setAttribute("data-active-tab", tabName);
  Object.keys(panels).forEach((k) => {
    if (panels[k]) panels[k].hidden = k !== tabName;
  });
  if (tabName === "playground") {
    ensureWasm().catch(() => {});
  }
}

const TAB_HASHES = new Map([
  ["auditor", "#auditor"],
  ["registry", "#scorecard"],
  ["inspector", "#elf-inspector"],
  ["playground", "#playground"],
  ["methodology", "#methodology"],
]);

const HASH_ROUTES = new Map([
  ["#auditor", { tab: "auditor", target: "auditor" }],
  ["#scorecard", { tab: "registry", target: "scorecard" }],
  ["#scorecard/tokens", { tab: "registry", target: "scorecard" }],
  ["#tokens", { tab: "registry", target: "scorecard" }],
  ["#registry", { tab: "registry", target: "scorecard" }],
  ["#elf-inspector", { tab: "inspector", target: "elf-inspector" }],
  ["#inspector", { tab: "inspector", target: "elf-inspector" }],
  ["#playground", { tab: "playground", target: "playground" }],
  ["#methodology", { tab: "methodology", target: "methodology" }],
  ["#legend", { tab: "methodology", target: "legend" }],
  ["#reproduce", { tab: "methodology", target: "reproduce" }],
]);

let stopInitialRouteAdjustment = () => {};
let lastRoutePath = window.location.pathname + window.location.search;

/* ---------- Cluster selection (Mainnet | Devnet) ---------- */
function clusterFromUrl() {
  try {
    const c = new URLSearchParams(window.location.search).get("cluster");
    return c && c.trim().toLowerCase() === "devnet" ? "devnet" : "mainnet";
  } catch {
    return "mainnet";
  }
}

let activeCluster = clusterFromUrl();

function clusterName(cluster) {
  return cluster === "devnet" ? "devnet" : "mainnet";
}

function applyClusterUi() {
  const devnet = activeCluster === "devnet";
  document.querySelectorAll(".cluster-option").forEach((b) => {
    const on = b.getAttribute("data-cluster") === activeCluster;
    b.setAttribute("aria-checked", on ? "true" : "false");
    b.tabIndex = on ? 0 : -1;
  });
  const descMain = document.getElementById("auditor-desc-mainnet");
  const descDev = document.getElementById("auditor-desc-devnet");
  if (descMain) descMain.hidden = devnet;
  if (descDev) descDev.hidden = !devnet;
  const note = document.getElementById("cluster-devnet-note");
  if (note) note.hidden = !devnet;
  const input = document.getElementById("live-program-input");
  if (input) {
    input.setAttribute("aria-label", "Solana " + clusterName(activeCluster) + " program ID or mint address");
    input.placeholder = "Program ID or mint address";
  }
  const bar = document.getElementById("auditor");
  if (bar) bar.classList.toggle("cluster-devnet", devnet);
}

function currentRouteUrl() {
  return window.location.pathname + window.location.search;
}

// Keeps the browser URL in sync with the selected cluster when no report deep link is open.
function syncClusterQuery(replace = true) {
  if (DEEP_LINK_RE.test(window.location.pathname)) return;
  const next = window.location.pathname + clusterQuery(activeCluster) + window.location.hash;
  if (next === currentRouteUrl() + window.location.hash) return;
  try {
    if (replace) window.history.replaceState(window.history.state, "", next);
    else window.history.pushState(window.history.state, "", next);
    lastRoutePath = currentRouteUrl();
  } catch {
    // Ignore history errors in restricted environments
  }
}

function selectCluster(cluster, opts = {}) {
  const next = cluster === "devnet" ? "devnet" : "mainnet";
  const changed = next !== activeCluster;
  activeCluster = next;
  applyClusterUi();
  if (!changed && !opts.force) return;
  const m = window.location.pathname.match(DEEP_LINK_RE);
  const input = document.getElementById("live-program-input");
  const box = document.getElementById("live-audit-result");
  const address = m ? m[2] : input && box && !box.hidden ? input.value.trim() : "";
  if (address) {
    runLiveAudit(address, { pushHistory: true });
  } else {
    liveAuditSeq += 1;
    const btn = document.getElementById("live-audit-btn");
    if (btn) btn.disabled = false;
    if (box && !box.hidden) {
      box.hidden = true;
      box.replaceChildren();
    }
    syncClusterQuery(false);
    syncLiveReset();
  }
}

function currentHashRoute() {
  return HASH_ROUTES.get(window.location.hash) || null;
}

function writeTabHash(hash) {
  stopInitialRouteAdjustment();
  if (!hash || window.location.hash === hash) return;
  try {
    window.history.pushState(
      window.history.state,
      "",
      window.location.pathname + window.location.search + hash
    );
  } catch {
    // Ignore history errors in restricted environments
  }
}

function scrollToRoute(route, behavior = "instant") {
  if (route && route.target !== "legend" && route.target !== "reproduce") {
    window.scrollTo({ top: 0, behavior });
    return;
  }
  const target = document.getElementById(route.target);
  if (!target) return;
  const header = document.querySelector(".topbar");
  const offset = (header ? header.getBoundingClientRect().height : 0) + 12;
  window.scrollTo({
    top: Math.max(0, window.scrollY + target.getBoundingClientRect().top - offset),
    behavior,
  });
}

function applyHashRoute() {
  const route = currentHashRoute();
  if (!route) return false;
  switchTab(route.tab);
  scrollToRoute(route);
  return true;
}

function routeBehavior() {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth";
}

/* ---------- Live Program & Mint Auditor ---------- */
let liveAuditSeq = 0;

function syncLiveReset() {
  const resetBtn = document.getElementById("live-reset-btn");
  const input = document.getElementById("live-program-input");
  const box = document.getElementById("live-audit-result");
  if (!resetBtn) return;
  const active = Boolean((input && input.value !== "") || (box && !box.hidden));
  resetBtn.hidden = !active;
}

function resetLiveAudit() {
  liveAuditSeq += 1;
  stopInitialRouteAdjustment();
  const input = document.getElementById("live-program-input");
  const btn = document.getElementById("live-audit-btn");
  const box = document.getElementById("live-audit-result");
  if (input) input.value = "";
  if (btn) btn.disabled = false;
  if (box) {
    box.hidden = true;
    box.replaceChildren();
  }
  const target = "/" + clusterQuery(activeCluster);
  if (currentRouteUrl() + window.location.hash !== target) {
    try {
      window.history.pushState({}, "", target);
      lastRoutePath = currentRouteUrl();
    } catch {
      // Ignore history errors in restricted environments
    }
  }
  applyClusterUi();
  switchTab("auditor");
  syncLiveReset();
  window.scrollTo({ top: 0, behavior: "instant" });
  if (input) input.focus({ preventScroll: true });
}

async function runLiveAudit(programId, opts = { pushHistory: true }) {
  const seq = ++liveAuditSeq;
  const input = document.getElementById("live-program-input");
  const btn = document.getElementById("live-audit-btn");
  const box = document.getElementById("live-audit-result");
  const trimmed = String(programId || "").trim();

  if (input) input.value = trimmed;
  switchTab("auditor");
  box.hidden = false;
  btn.disabled = false;
  syncLiveReset();

  if (!trimmed) {
    box.innerHTML = '<div class="wb-error">Enter a Solana ' + clusterName(activeCluster) + " program ID or token mint address.</div>";
    return;
  }
  if (!isValidSolanaPubkey(trimmed)) {
    box.innerHTML =
      '<div class="wb-error">Invalid Base58 address: ' + esc(trimmed) + "</div>";
    return;
  }

  const deepLinkMatch = window.location.pathname.match(DEEP_LINK_RE);
  if (opts.pushHistory && !(deepLinkMatch && deepLinkMatch[2] === trimmed && clusterFromUrl() === activeCluster)) {
    setDeepLink("/program/" + trimmed, { program: trimmed, cluster: activeCluster });
  }

  btn.disabled = true;
  box.innerHTML =
    '<div class="wb-loading">Reading Solana ' + clusterName(activeCluster) + " at finalized commitment for <code>" +
    esc(trimmed) +
    "</code>…</div>";

  try {
    const requestedCluster = activeCluster;
    const resp = await fetch(
      "/api/audit?program=" + encodeURIComponent(trimmed) + (requestedCluster === "devnet" ? "&cluster=devnet" : ""),
      {
      headers: { Accept: "application/json" },
    });
    const data = await resp.json();
    if (seq !== liveAuditSeq || requestedCluster !== activeCluster) return;
    if (!resp.ok) {
      if (data && data.kind === "token_account" && data.mint) {
        box.innerHTML = renderTokenAccountNotice(data);
      } else {
        box.innerHTML =
          '<div class="wb-error">' + esc(data.error || "Audit failed (HTTP " + resp.status + ")") + "</div>";
      }
      return;
    }
    if (data && data.kind === "mint") {
      if (opts.pushHistory !== false || window.location.pathname.startsWith("/program/")) {
        setDeepLink("/mint/" + data.mint, { mint: data.mint, cluster: activeCluster }, true);
      }
      const snapshot = requestedCluster === "devnet" ? null : await loadNativeSolSnapshot(data);
      if (seq !== liveAuditSeq || requestedCluster !== activeCluster) return;
      renderLiveMintResult(box, data, snapshot);
      return;
    }
    if (opts.pushHistory !== false || window.location.pathname.startsWith("/mint/")) {
      setDeepLink("/program/" + data.program_id, { program: data.program_id, cluster: activeCluster }, true);
    }
    renderLiveAuditResult(box, data);
  } catch (err) {
    if (seq !== liveAuditSeq) return;
    box.innerHTML =
      '<div class="wb-error">Verification request failed: ' + esc(err.message || err) + "</div>";
  } finally {
    if (seq === liveAuditSeq) btn.disabled = false;
    syncLiveReset();
  }
}

const DEEP_LINK_RE = /^\/(program|mint)\/([1-9A-HJ-NP-Za-km-z]{32,44})\/?$/;

function setDeepLink(path, state, replace = false) {
  const target = path + clusterQuery(activeCluster);
  if (currentRouteUrl() === target) return;
  const samePath = window.location.pathname === path;
  try {
    if (replace || samePath) window.history.replaceState(state, "", target);
    else window.history.pushState(state, "", target);
    lastRoutePath = currentRouteUrl();
  } catch {
    // Ignore history errors in restricted environments
  }
}

function bindLiveClose(box) {
  const closeBtn = box.querySelector("#live-close-btn");
  if (closeBtn) closeBtn.addEventListener("click", resetLiveAudit);
}

function renderLiveMintResult(box, d, snapshot = null) {
  box.innerHTML = renderMintReport(d, snapshot);
  bindLiveClose(box);
}


function proofChainStatusPill(status) {
  if (status === "proved") return '<span class="pill pc-pill pc-proved">Proved</span>';
  if (status === "checked") return '<span class="pill pc-pill pc-checked">Checked</span>';
  if (status === "broken") return '<span class="pill pc-pill pc-broken">Broken</span>';
  return '<span class="pill pc-pill pc-not-checked">Not checked</span>';
}

function proofChainSummaryLine(summary) {
  if (!summary || typeof summary !== "object") return "";
  const parts = [];
  if (summary.proved) parts.push(fmtInt(summary.proved) + " proved");
  if (summary.checked) parts.push(fmtInt(summary.checked) + " checked");
  if (summary.broken) parts.push(fmtInt(summary.broken) + " broken");
  if (summary.not_checked) parts.push(fmtInt(summary.not_checked) + " not checked");
  return parts.join(" · ");
}

function renderProofChainSection(proofChain) {
  if (!proofChain || !Array.isArray(proofChain.links) || proofChain.links.length === 0) {
    return "";
  }
  const rows = proofChain.links
    .map((link, idx) => {
      let extraHtml = "";
      if (link.id === "model_proof" && link.evidence && Array.isArray(link.evidence.proofs) && link.evidence.proofs.length > 0) {
        const items = link.evidence.proofs
          .map((p) => {
            const href = safeHttpsUrl(p.url);
            const titleHtml = href
              ? '<a href="' + esc(href) + '" target="_blank" rel="noopener">' + esc(p.title) + " ↗</a>"
              : esc(p.title);
            const tags = [];
            if (p.level) tags.push('<span class="pc-tag pc-tag-level">' + esc(p.level) + "</span>");
            if (p.source === "lean_bounty") tags.push('<span class="pc-tag">bounty</span>');
            else if (p.source === "lean_directory") tags.push('<span class="pc-tag">directory</span>');
            return "<li>" + titleHtml + (tags.length ? " " + tags.join(" ") : "") + "</li>";
          })
          .join("");
        extraHtml = '<ul class="pc-proof-list">' + items + "</ul>";
      } else if (Array.isArray(link.links) && link.links.length > 0) {
        const linkItems = link.links
          .map((item) => {
            const href = safeHttpsUrl(item.url);
            if (!href) return "";
            return '<a class="pc-link" href="' + esc(href) + '" target="_blank" rel="noopener">' + esc(item.label || href) + " ↗</a>";
          })
          .filter(Boolean)
          .join(" ");
        if (linkItems) extraHtml = '<div class="pc-links">' + linkItems + "</div>";
      }

      return (
        '<div class="pc-row">' +
        '<div class="pc-step">' +
        '<span class="pc-num">' +
        String(idx + 1) +
        "</span>" +
        '<span class="pc-label">' +
        esc(link.label || link.id) +
        "</span>" +
        "</div>" +
        '<div class="pc-status">' +
        proofChainStatusPill(link.status) +
        "</div>" +
        '<div class="pc-detail">' +
        '<div class="pc-summary">' +
        esc(link.summary || "") +
        "</div>" +
        extraHtml +
        "</div>" +
        "</div>"
      );
    })
    .join("");

  const summaryText = proofChainSummaryLine(proofChain.summary);
  const footnote =
    proofChain.note ||
    "Shows what has been checked along the chain from formal proof to deployed bytecode, not a safety rating.";

  return (
    '<section class="proof-chain-panel" aria-label="Proof chain">' +
    '<div class="pc-head">' +
    '<h3 class="pc-title">Proof chain</h3>' +
    (summaryText ? '<span class="pc-meta">' + esc(summaryText) + "</span>" : "") +
    "</div>" +
    '<div class="pc-rows">' +
    rows +
    "</div>" +
    '<p class="pc-footnote">' +
    esc(footnote) +
    "</p>" +
    "</section>"
  );
}

function renderLiveAuditResult(box, d) {
  const cluster = clusterOf(d);
  const shareUrl = window.location.origin + "/program/" + d.program_id + clusterQuery(cluster);
  const elf = d.elf;
  const vb = d.verified_build;
  const ua = d.upgrade_authority;

  let authorityDetail = "None (permanently immutable)";
  let authorityHeading = ua ? ua.status : "unknown";
  if (ua && ua.status === "upgradeable" && ua.authority) {
    authorityHeading = ua.key_kind_label || "upgradeable";
    const ctrlPart = ua.controller && ua.controller.label ? " · " + ua.controller.label : "";
    authorityDetail = ua.authority + ctrlPart;
  } else if (ua && ua.leftover_authority_bytes) {
    authorityDetail = "Immutable (leftover bytes: " + ua.leftover_authority_bytes + ")";
  } else if (ua && ua.note) {
    authorityDetail = ua.note;
  }

  const vbNotApplicable = Boolean(vb && vb.status === "not_applicable");
  const repoUrl = vb ? safeHttpsUrl(vb.repo_url) : null;
  const repoHtml = vbNotApplicable
    ? '<span class="muted">N/A (Mainnet only)</span>'
    : repoUrl
      ? '<a href="' +
        esc(repoUrl) +
        '" target="_blank" rel="noopener">Verified Source Repo ↗</a>'
      : '<span class="muted">No repo URL</span>';

  const hashesInner = d.hashes
    ? 
      '<div class="wb-hashes">' +
      '<div class="wb-hash-row"><span class="h-name">Padded (' +
      fmtInt(d.hashes.padded_len) +
      " B)</span><code>" +
      esc(d.hashes.padded_sha256) +
      "</code>" +
      copyBtn(d.hashes.padded_sha256, "padded SHA-256") +
      "</div>" +
      '<div class="wb-hash-row"><span class="h-name">Stripped (' +
      fmtInt(d.hashes.stripped_len) +
      " B)</span><code>" +
      esc(d.hashes.stripped_sha256) +
      "</code>" +
      copyBtn(d.hashes.stripped_sha256, "stripped SHA-256") +
      "</div>" +
      '<div class="wb-hash-row"><span class="h-name">ELF Extent (' +
      fmtInt(d.hashes.elf_bytes) +
      " B)</span><code>" +
      esc(d.hashes.elf_extent_sha256) +
      "</code>" +
      copyBtn(d.hashes.elf_extent_sha256, "ELF extent SHA-256") +
      "</div>" +
      "</div>"
    : "";
  const hashesHtml = hashesInner
    ? reportDrawer("ProgramData SHA-256", "padded · stripped · ELF extent", hashesInner)
    : "";

  const syscallCount = elf && elf.syscalls ? elf.syscalls.length : 0;
  const sectionCount = elf && elf.sections ? elf.sections.length : 0;
  const elfHtml = elf
    ? reportDrawer(
        "Syscalls and precompiles",
        fmtInt(syscallCount) + (syscallCount === 1 ? " syscall" : " syscalls"),
        renderSyscallTable(elf.syscalls)
      ) +
      (sectionCount
        ? reportDrawer(
            "ELF sections and binary metadata",
            fmtInt(sectionCount) + (sectionCount === 1 ? " section" : " sections"),
            renderSectionsTable(elf.sections).replace(/<h3 class="wb-subhead">ELF Sections \(\d+\)<\/h3>/, "")
          )
        : "")
    : d.elf_error
    ? '<div class="wb-error">ELF parse error: ' + esc(d.elf_error) + "</div>"
    : "";

  box.innerHTML =
    clusterBanner(cluster) +
    '<div class="live-head">' +
    '<div class="live-title">' +
    '<div><code>' +
    esc(d.program_id) +
    "</code> " +
    copyBtn(d.program_id, "program ID") +
    "</div>" +
    '<div class="live-badges">' +
    clusterPill(cluster) +
    (d.post_quantum ? pqStatusPill(d.post_quantum.status) : "") +
    (d.post_quantum && d.post_quantum.immutable_ecc_locked ? '<span class="pill pq-locked">Immutable ECC</span>' : "") +
    (d.post_quantum && d.post_quantum.bn254_exposed ? '<span class="pill pq-bn254">BN254</span>' : "") +
    authorityPill(ua) +
    verifiedBuildPill(vb) +
    (elf ? '<span class="pill p-info">sBPF ' + esc(elf.sbpf_version) + "</span>" : "") +
    (elf ? renderCapabilitiesBadges(elf.capabilities) : "") +
    "</div>" +
    "</div>" +
    '<div class="live-actions">' +
    '<a class="btn-secondary back-registry-btn" href="/#scorecard" data-registry-back="programs">← Back to Programs</a>' +
    explorerLink(d.program_id, cluster) +
    copyBtn(shareUrl, "shareable link").replace(">Copy<", ">Share Link<") +
    '<button type="button" class="btn-secondary reset-btn" id="live-close-btn" aria-label="Reset auditor">Reset</button>' +
    "</div>" +
    "</div>" +
    '<div class="wb-grid">' +
    '<div class="wb-stat"><div class="s-label">Upgrade Authority</div><div class="s-val">' +
    esc(authorityHeading) +
    '</div><div class="s-sub">' +
    esc(authorityDetail) +
    "</div></div>" +
    '<div class="wb-stat"><div class="s-label">Loader / ProgramData</div><div class="s-val">' +
    esc(d.loader_kind) +
    '</div><div class="s-sub">' +
    esc(d.programdata || d.loader) +
    "</div></div>" +
    '<div class="wb-stat"><div class="s-label">Slots (Finalized / Deployed)</div><div class="s-val">' +
    fmtInt(d.rpc_slot) +
    '</div><div class="s-sub">Deployed slot: ' +
    (d.last_deployed_slot != null ? fmtInt(d.last_deployed_slot) : "n/a") +
    "</div></div>" +
    '<div class="wb-stat"><div class="s-label">sBPF ELF Footprint</div><div class="s-val">' +
    (elf ? fmtInt(elf.elf_bytes) + " B ELF" : "No ELF") +
    '</div><div class="s-sub">' +
    (elf ? ".text " + fmtInt(elf.text_bytes) + " B · total " + fmtInt(elf.total_bytes) + " B" : d.loader_kind) +
    "</div></div>" +
    '<div class="wb-stat"><div class="s-label">OtterSec Verified Build</div><div class="s-val">' +
    repoHtml +
    '</div><div class="s-sub">' +
    esc(vb ? vb.note : "") +
    "</div></div>" +
    "</div>" +
    renderProofChainSection(d.proof_chain) +
    (function () {
      const pq =
        d.post_quantum ||
        (elf
          ? classifyPostQuantum(elf.syscalls, ua, null, elf.post_quantum)
          : null);
      const panel = renderPostQuantumPanel(pq);
      if (!pq) return panel;
      return reportDrawer("Post-quantum readiness", esc(pqSummaryLine(pq)), panel.replace('<h3 class="wb-subhead">Post-Quantum Readiness</h3>', ""));
    })() +
    hashesHtml +
    elfHtml;

  bindLiveClose(box);
}

/* ---------- Client-Side .so ELF Inspector ---------- */
let currentLocalElf = null;
let elfSeq = 0;

function elfResetButton() {
  return '<div class="live-actions"><button type="button" id="elf-reset-btn" class="btn-secondary reset-btn" aria-label="Reset ELF Inspector">Reset</button></div>';
}

function resetElfInspector() {
  elfSeq += 1;
  currentLocalElf = null;
  const fileInput = document.getElementById("elf-file-input");
  const dropzone = document.getElementById("elf-dropzone");
  const reportBox = document.getElementById("elf-report");
  const compareInput = document.getElementById("elf-compare-input");
  const compareStatus = document.getElementById("elf-compare-status");
  if (compareInput) compareInput.value = "";
  if (compareStatus) compareStatus.replaceChildren();
  if (fileInput) fileInput.value = "";
  if (reportBox) {
    reportBox.hidden = true;
    reportBox.replaceChildren();
  }
  if (dropzone) {
    dropzone.hidden = false;
    dropzone.classList.remove("dragover");
    dropzone.focus({ preventScroll: true });
  }
}

function bindElfReset(box) {
  const btn = box.querySelector("#elf-reset-btn");
  if (btn) btn.addEventListener("click", resetElfInspector);
}

function renderElfError(message) {
  const reportBox = document.getElementById("elf-report");
  currentLocalElf = null;
  reportBox.hidden = false;
  reportBox.innerHTML =
    '<div class="live-head"><div class="wb-error">' + esc(message) + "</div>" +
    elfResetButton() +
    "</div>";
  bindElfReset(reportBox);
}

async function inspectElfBytes(bytes, label) {
  const seq = ++elfSeq;
  const reportBox = document.getElementById("elf-report");
  reportBox.hidden = false;
  reportBox.innerHTML =
    '<div class="live-head"><div class="wb-loading">Decoding ELF64 binary locally…</div>' +
    elfResetButton() +
    "</div>";
  bindElfReset(reportBox);
  try {
    const analysis = await analyzeElf(bytes, label);
    if (seq !== elfSeq) return;
    currentLocalElf = analysis;
    renderLocalElfReport(reportBox, analysis);
  } catch (err) {
    if (seq !== elfSeq) return;
    renderElfError("Could not parse ELF binary (" + label + "): " + (err.message || err));
  }
}

function renderLocalElfReport(box, a) {
  box.innerHTML =
    '<div class="live-head">' +
    '<div class="live-title">' +
    "<div><code>" +
    esc(a.source) +
    "</code></div>" +
    '<div class="live-badges">' +
    '<span class="pill p-info">sBPF ' +
    esc(a.sbpf_version) +
    "</span>" +
    '<span class="pill p-muted">' +
    esc(a.machine_name) +
    "</span>" +
    (a.sbpf_version === "v3"
      ? (a.strict_v3_issues && a.strict_v3_issues.length > 0
          ? '<span class="pill p-bad" title="' + esc(a.strict_v3_issues.join("; ")) + '">Non-strict v3</span>'
          : '<span class="pill p-ok">Strict v3</span>')
      : "") +
    renderCapabilitiesBadges(a.capabilities) +
    "</div>" +
    "</div>" +
    elfResetButton() +
    "</div>" +
    '<div class="wb-grid">' +
    '<div class="wb-stat"><div class="s-label">Total File Size</div><div class="s-val">' +
    fmtInt(a.total_bytes) +
    ' B</div><div class="s-sub">ELF extent: ' +
    fmtInt(a.elf_bytes) +
    " B</div></div>" +
    '<div class="wb-stat"><div class="s-label">.text Code Size</div><div class="s-val">' +
    fmtInt(a.text_bytes) +
    ' B</div><div class="s-sub">Entry: 0x' +
    Number(a.entry_point || 0).toString(16) +
    "</div></div>" +
    '<div class="wb-stat"><div class="s-label">Trailing Bytes</div><div class="s-val">' +
    fmtInt(a.trailing_bytes) +
    ' B</div><div class="s-sub">' +
    (a.trailing_bytes === 0 ? "Exact ELF boundary" : a.trailing_all_zero ? "All zero padding" : "Non-zero trailing data") +
    "</div></div>" +
    '<div class="wb-stat"><div class="s-label">Syscalls</div><div class="s-val">' +
    fmtInt(a.syscalls.length) +
    '</div><div class="s-sub">Panic/abort: ' +
    (a.capabilities.uses_panic ? "present" : "0") +
    "</div></div>" +
    "</div>" +
    '<h3 class="wb-subhead">SHA-256 digests, computed locally with Web Crypto</h3>' +
    '<div class="wb-hashes">' +
    '<div class="wb-hash-row"><span class="h-name">Padded (' +
    fmtInt(a.hashes.padded_len) +
    " B)</span><code>" +
    esc(a.hashes.padded_sha256) +
    "</code>" +
    copyBtn(a.hashes.padded_sha256, "padded SHA-256") +
    "</div>" +
    '<div class="wb-hash-row"><span class="h-name">Stripped (' +
    fmtInt(a.hashes.stripped_len) +
    " B)</span><code>" +
    esc(a.hashes.stripped_sha256) +
    "</code>" +
    copyBtn(a.hashes.stripped_sha256, "stripped SHA-256") +
    "</div>" +
    '<div class="wb-hash-row"><span class="h-name">ELF Extent (' +
    fmtInt(a.elf_bytes) +
    " B)</span><code>" +
    esc(a.elf_sha256) +
    "</code>" +
    copyBtn(a.elf_sha256, "ELF extent SHA-256") +
    "</div>" +
    "</div>" +
    '<div class="compare-box">' +
    "<h3>Compare with a live Mainnet program</h3>" +
    '<form id="elf-compare-form" class="audit-form" novalidate>' +
    '<input id="elf-compare-input" class="audit-input" type="text" placeholder="Mainnet program ID" autocomplete="off" spellcheck="false">' +
    '<button type="submit" class="btn-secondary">Compare</button>' +
    "</form>" +
    '<div id="elf-compare-status" class="compare-status"></div>' +
    "</div>" +
    renderPostQuantumPanel(a.post_quantum || classifyPostQuantum(a.syscalls, true), { localArtifact: true }) +
    '<h3 class="wb-subhead">Decoded Syscalls (' +
    fmtInt(a.syscalls.length) +
    ")</h3>" +
    renderSyscallTable(a.syscalls) +
    renderSectionsTable(a.sections);

  bindElfReset(box);
  const cmpForm = document.getElementById("elf-compare-form");
  if (cmpForm) {
    let compareSeq = 0;
    cmpForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const seq = ++compareSeq;
      const targetId = document.getElementById("elf-compare-input").value.trim();
      const out = document.getElementById("elf-compare-status");
      if (!isValidSolanaPubkey(targetId)) {
        out.innerHTML = '<div class="wb-error">Enter a valid Base58 Solana Program ID.</div>';
        return;
      }
      out.innerHTML = '<span class="muted small">Fetching live ProgramData hashes…</span>';
      try {
        const resp = await fetch("/api/audit?program=" + encodeURIComponent(targetId));
        const live = await resp.json();
        if (!out.isConnected || seq !== compareSeq) return;
        if (!resp.ok || !live.hashes) {
          out.innerHTML =
            '<div class="wb-error">' + esc(live.error || "Program has no comparable ELF hashes.") + "</div>";
          return;
        }
        const liveDigests = {
          padded_sha256: live.hashes.padded_sha256,
          stripped_sha256: live.hashes.stripped_sha256,
          elf_extent_sha256: live.hashes.elf_extent_sha256,
        };
        const hitPadded = matchDigest(a.hashes.padded_sha256, liveDigests);
        const hitStripped = matchDigest(a.hashes.stripped_sha256, liveDigests);
        const hitExtent = matchDigest(a.elf_sha256, liveDigests);
        if (hitPadded === "padded" || hitPadded === "padded_and_stripped") {
          out.innerHTML =
            '<span class="pill p-ok">Exact Match</span> Local binary matches live mainnet ProgramData padded SHA-256 for <code>' +
            esc(targetId) +
            "</code>.";
        } else if (hitStripped || hitExtent) {
          out.innerHTML =
            '<span class="pill p-ok">Stripped / ELF Extent Match</span> Local binary matches live mainnet ProgramData (' +
            esc(hitStripped || hitExtent) +
            ") for <code>" +
            esc(targetId) +
            "</code>.";
        } else {
          out.innerHTML =
            '<span class="pill p-bad">Mismatch</span> Local SHA-256 does not match live mainnet ProgramData for <code>' +
            esc(targetId) +
            "</code> (live stripped: <code>" +
            esc(live.hashes.stripped_sha256.slice(0, 16)) +
            "…</code>).";
        }
      } catch (err) {
        if (!out.isConnected || seq !== compareSeq) return;
        out.innerHTML = '<div class="wb-error">Compare failed: ' + esc(err.message || err) + "</div>";
      }
    });
  }
}

/* ---------- .rsvm WebAssembly Playground ---------- */
let wasmInstance = null;
let wasmPromise = null;
let lastCompileResult = null;
let activePgOutTab = "elf";

async function ensureWasm() {
  if (wasmInstance) return wasmInstance;
  if (!wasmPromise) {
    const statusEl = document.getElementById("wasm-status");
    if (statusEl) statusEl.textContent = "Loading rootsvm_wasm.wasm…";
    wasmPromise = (async () => {
      const resp = await fetch("/assets/rootsvm_wasm.wasm");
      if (!resp.ok) throw new Error("Failed to fetch WASM module (HTTP " + resp.status + ")");
      let mod;
      if (WebAssembly.instantiateStreaming) {
        try {
          mod = await WebAssembly.instantiateStreaming(resp.clone(), {});
        } catch {
          const buf = await resp.arrayBuffer();
          mod = await WebAssembly.instantiate(buf, {});
        }
      } else {
        const buf = await resp.arrayBuffer();
        mod = await WebAssembly.instantiate(buf, {});
      }
      wasmInstance = mod.instance;
      if (statusEl) statusEl.textContent = "WASM compiler loaded (rootsvm-lang v0.1)";
      return wasmInstance;
    })();
  }
  return wasmPromise;
}

async function compileRsvmWasm(sourceText) {
  const inst = await ensureWasm();
  const { memory, alloc, dealloc, compile_rsvm } = inst.exports;
  const inputBytes = textEncoder.encode(sourceText);
  const inPtr = alloc(inputBytes.length);
  new Uint8Array(memory.buffer, inPtr, inputBytes.length).set(inputBytes);

  let packed;
  try {
    packed = compile_rsvm(inPtr, inputBytes.length);
  } finally {
    dealloc(inPtr, inputBytes.length);
  }

  const packedBig = BigInt(packed);
  const outPtr = Number(packedBig & 0xffffffffn);
  const outLen = Number((packedBig >> 32n) & 0xffffffffn);
  const outBytes = new Uint8Array(memory.buffer, outPtr, outLen).slice();
  dealloc(outPtr, outLen);

  return JSON.parse(textDecoder.decode(outBytes));
}

function renderPlaygroundOutput() {
  const outEl = document.getElementById("pg-output");
  const actionsEl = document.getElementById("pg-out-actions");
  if (!lastCompileResult) return;

  if (!lastCompileResult.ok) {
    actionsEl.innerHTML = "";
    outEl.innerHTML =
      '<div class="wb-error">Compile error:\n' + esc(lastCompileResult.error || "Unknown error") + "</div>";
    return;
  }

  const r = lastCompileResult;
  const elfBytes = decodeBase64(r.elf_base64);
  const analysis = r.elf_analysis;

  if (activePgOutTab === "elf") {
    actionsEl.innerHTML =
      '<button type="button" class="btn-secondary" id="pg-download-so">Download ' +
      esc(r.receipt.program_name) +
      ".so</button>" +
      '<button type="button" class="btn-secondary" id="pg-open-inspector">Open in ELF Binary Inspector</button>';

    outEl.innerHTML =
      '<div class="live-badges pg-result-badges">' +
      '<span class="pill p-ok">Compilation succeeded</span>' +
      '<span class="pill p-info">sBPF ' +
      esc(r.receipt.sbpf_version) +
      "</span>" +
      (analysis ? renderCapabilitiesBadges(analysis.capabilities) : "") +
      "</div>" +
      '<div class="wb-grid">' +
      '<div class="wb-stat"><div class="s-label">ELF Size</div><div class="s-val">' +
      fmtInt(r.receipt.elf_size) +
      ' B</div><div class="s-sub">.text ' +
      fmtInt(analysis ? analysis.text_bytes : 0) +
      " B</div></div>" +
      '<div class="wb-stat"><div class="s-label">Instructions</div><div class="s-val">' +
      esc((r.receipt.instructions || []).join(", ")) +
      '</div><div class="s-sub">Accounts: ' +
      fmtInt((r.receipt.accounts || []).length) +
      "</div></div>" +
      '<div class="wb-stat"><div class="s-label">Syscalls</div><div class="s-val">' +
      esc((r.receipt.emitted_syscalls || []).join(", ") || "none") +
      '</div><div class="s-sub">Panic/abort: 0</div></div>' +
      "</div>" +
      '<div class="wb-hashes">' +
      '<div class="wb-hash-row"><span class="h-name">ELF SHA-256</span><code>' +
      esc(r.receipt.elf_sha256) +
      "</code>" +
      copyBtn(r.receipt.elf_sha256, "ELF SHA-256") +
      "</div>" +
      "</div>" +
      (analysis ? renderPostQuantumPanel(analysis.post_quantum || classifyPostQuantum(analysis.syscalls, true), { localArtifact: true }) : "") +
      (analysis ? '<h3 class="wb-subhead">Decoded Syscalls</h3>' + renderSyscallTable(analysis.syscalls) : "");

    const dlBtn = document.getElementById("pg-download-so");
    if (dlBtn) {
      dlBtn.addEventListener("click", () => {
        const blob = new Blob([elfBytes], { type: "application/octet-stream" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = (r.receipt.program_name || "program") + ".so";
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      });
    }
    const openBtn = document.getElementById("pg-open-inspector");
    if (openBtn) {
      openBtn.addEventListener("click", () => {
        switchTab("inspector");
        writeTabHash(TAB_HASHES.get("inspector"));
        inspectElfBytes(elfBytes, (r.receipt.program_name || "program") + ".so");
      });
    }
  } else if (activePgOutTab === "lean") {
    actionsEl.innerHTML = copyBtn(r.lean_source, "Lean 4 proof").replace(">Copy<", ">Copy .lean<");
    outEl.innerHTML = '<pre class="pg-code">' + esc(r.lean_source) + "</pre>";
  } else {
    const pretty = JSON.stringify(r.receipt, null, 2);
    actionsEl.innerHTML = copyBtn(pretty, "receipt JSON").replace(">Copy<", ">Copy JSON<");
    outEl.innerHTML = '<pre class="pg-code">' + esc(pretty) + "</pre>";
  }
}

let pgCompileSeq = 0;

function syncPlaygroundPreset(key) {
  document.querySelectorAll("[data-pg-preset]").forEach((btn) => {
    btn.setAttribute("aria-pressed", btn.getAttribute("data-pg-preset") === key ? "true" : "false");
  });
}

async function runPlaygroundCompile() {
  const seq = ++pgCompileSeq;
  const editor = document.getElementById("pg-editor");
  const btn = document.getElementById("pg-compile-btn");
  const outEl = document.getElementById("pg-output");
  btn.disabled = true;
  outEl.innerHTML = '<div class="wb-loading">Compiling in WebAssembly…</div>';
  try {
    const result = await compileRsvmWasm(editor.value);
    if (seq !== pgCompileSeq) return;
    lastCompileResult = result;
    renderPlaygroundOutput();
  } catch (err) {
    if (seq !== pgCompileSeq) return;
    lastCompileResult = { ok: false, error: String(err.message || err) };
    renderPlaygroundOutput();
  } finally {
    if (seq === pgCompileSeq) btn.disabled = false;
  }
}

function resetPlayground() {
  const editor = document.getElementById("pg-editor");
  if (!editor) return;
  editor.value = PRESETS.vault;
  editor.scrollTop = 0;
  editor.setSelectionRange(0, 0);
  syncPlaygroundPreset("vault");
  lastCompileResult = null;
  activePgOutTab = "elf";
  document.querySelectorAll("[data-pg-out]").forEach((tab) => {
    tab.setAttribute("aria-selected", tab.getAttribute("data-pg-out") === "elf" ? "true" : "false");
  });
  const actionsEl = document.getElementById("pg-out-actions");
  if (actionsEl) actionsEl.replaceChildren();
  return runPlaygroundCompile();
}

/* ---------- Boot ---------- */
function initWorkbench() {
  // Workbench tabs
  document.querySelectorAll("[data-wb-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tab = btn.getAttribute("data-wb-tab");
      switchTab(tab);
      writeTabHash(TAB_HASHES.get(tab));
      window.scrollTo({ top: 0, behavior: "instant" });
    });
  });
  const tablist = document.querySelector('.app-tabs[role="tablist"]');
  if (tablist) {
    tablist.addEventListener("keydown", (ev) => {
      const keys = ["ArrowLeft", "ArrowRight", "Home", "End"];
      if (!keys.includes(ev.key)) return;
      const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
      const i = tabs.indexOf(document.activeElement);
      if (i < 0) return;
      ev.preventDefault();
      let next = i;
      if (ev.key === "ArrowRight") next = (i + 1) % tabs.length;
      if (ev.key === "ArrowLeft") next = (i - 1 + tabs.length) % tabs.length;
      if (ev.key === "Home") next = 0;
      if (ev.key === "End") next = tabs.length - 1;
      const btn = tabs[next];
      btn.focus();
      const tab = btn.getAttribute("data-wb-tab");
      switchTab(tab);
      writeTabHash(TAB_HASHES.get(tab));
    });
  }
  document.addEventListener("click", (ev) => {
    if (ev.defaultPrevented || !(ev.target instanceof Element)) return;
    const link = ev.target.closest('a[href="#scorecard"], a[href="#auditor"], a[href="#methodology"], a[href="#registry"]');
    if (!link) return;
    if (
      ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey ||
      (link.hasAttribute("target") && link.getAttribute("target") !== "_self")
    ) return;
    const href = link.getAttribute("href") || "";
    const hash = href;
    const route = HASH_ROUTES.get(hash);
    if (!route) return;
    ev.preventDefault();
    switchTab(route.tab);
    writeTabHash(hash);
    scrollToRoute(route, routeBehavior());
  });

  // Cluster toggle (Mainnet | Devnet)
  applyClusterUi();
  const clusterToggle = document.querySelector(".cluster-toggle");
  if (clusterToggle) {
    clusterToggle.addEventListener("click", (ev) => {
      const b = ev.target instanceof Element ? ev.target.closest(".cluster-option") : null;
      if (!b) return;
      selectCluster(b.getAttribute("data-cluster"));
    });
    clusterToggle.addEventListener("keydown", (ev) => {
      if (!["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Home", "End"].includes(ev.key)) return;
      ev.preventDefault();
      const next = ev.key === "Home" ? "mainnet" : ev.key === "End" ? "devnet" : activeCluster === "devnet" ? "mainnet" : "devnet";
      selectCluster(next);
      const target = clusterToggle.querySelector('.cluster-option[data-cluster="' + next + '"]');
      if (target) target.focus();
    });
  }

  // Live Auditor form + chips
  const liveForm = document.getElementById("live-audit-form");
  if (liveForm) {
    liveForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const val = document.getElementById("live-program-input").value;
      runLiveAudit(val, { pushHistory: true });
    });
  }
  const liveInput = document.getElementById("live-program-input");
  const liveResetBtn = document.getElementById("live-reset-btn");
  if (liveInput) {
    liveInput.addEventListener("input", syncLiveReset);
    liveInput.addEventListener("change", syncLiveReset);
  }
  if (liveResetBtn) liveResetBtn.addEventListener("click", resetLiveAudit);
  window.addEventListener("pageshow", syncLiveReset);
  syncLiveReset();

  document.addEventListener("click", (ev) => {
    if (ev.defaultPrevented || !(ev.target instanceof Element)) return;
    const backBtn = ev.target.closest("[data-registry-back]");
    if (backBtn) {
      ev.preventDefault();
      const targetView = backBtn.getAttribute("data-registry-back") === "mints" ? "mints" : "programs";
      const targetHash = targetView === "mints" ? "#scorecard/tokens" : "#scorecard";
      const nextUrl = "/" + targetHash;
      try {
        window.history.pushState({}, "", nextUrl);
        lastRoutePath = currentRouteUrl();
      } catch {
        // Ignore history errors
      }
      switchTab("registry");
      const toggleBtn = document.getElementById(targetView === "mints" ? "reg-tab-mints" : "reg-tab-programs");
      if (toggleBtn) toggleBtn.click();
      window.scrollTo({ top: 0, behavior: "instant" });
      return;
    }
    const chip = ev.target.closest("[data-live-program]");
    if (!chip) return;
    if (chip.tagName === "A") {
      if (ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
      ev.preventDefault();
    }
    runLiveAudit(chip.getAttribute("data-live-program"), { pushHistory: true });
    const bar = document.getElementById("auditor");
    if (bar && chip.closest("#live-audit-result")) bar.scrollIntoView({ block: "start", behavior: routeBehavior() });
  });

  // Browser back/forward for /program/<ID> and workbench tabs
  window.addEventListener("popstate", () => {
    stopInitialRouteAdjustment();
    const pathChanged = currentRouteUrl() !== lastRoutePath;
    lastRoutePath = currentRouteUrl();
    const urlCluster = clusterFromUrl();
    if (urlCluster !== activeCluster) {
      activeCluster = urlCluster;
      applyClusterUi();
    }
    const m = window.location.pathname.match(DEEP_LINK_RE);
    if (m && pathChanged) {
      runLiveAudit(m[2], { pushHistory: false });
    } else if (!m && pathChanged) {
      liveAuditSeq += 1;
      const box = document.getElementById("live-audit-result");
      const btn = document.getElementById("live-audit-btn");
      if (btn) btn.disabled = false;
      if (box) {
        box.hidden = true;
        box.replaceChildren();
      }
      const input = document.getElementById("live-program-input");
      if (input) input.value = "";
    }
    syncLiveReset();
    if (!applyHashRoute()) {
      if (!window.location.hash || window.location.hash === "#" || pathChanged) {
        switchTab("auditor");
      }
    }
  });

  window.addEventListener("hashchange", () => {
    stopInitialRouteAdjustment();
    if (!applyHashRoute() && (!window.location.hash || window.location.hash === "#")) {
      switchTab("auditor");
    }
  });

  // Auto-trigger if loaded directly at /program/<ID>
  const initialMatch = window.location.pathname.match(DEEP_LINK_RE);
  if (initialMatch) {
    switchTab("auditor");
    runLiveAudit(initialMatch[2], { pushHistory: false });
  } else if (activeCluster === "devnet") {
    switchTab("auditor");
  }

  // ELF Inspector dropzone + file picker + example loader
  const dropzone = document.getElementById("elf-dropzone");
  const fileInput = document.getElementById("elf-file-input");
  const pickBtn = document.getElementById("elf-pick-btn");
  const exampleBtn = document.getElementById("elf-load-example-btn");

  const handleFile = (file) => {
    if (!file) return;
    const seq = ++elfSeq;
    file.arrayBuffer().then(
      (buf) => {
        if (seq === elfSeq) inspectElfBytes(new Uint8Array(buf), file.name);
      },
      (err) => {
        if (seq === elfSeq) renderElfError("Could not read " + file.name + ": " + (err.message || err));
      }
    );
  };

  if (pickBtn && fileInput) {
    pickBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      fileInput.click();
    });
    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files[0]) handleFile(fileInput.files[0]);
      fileInput.value = "";
    });
  }
  if (exampleBtn) {
    exampleBtn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const seq = ++elfSeq;
      try {
        const resp = await fetch("/assets/vault_v1.so");
        if (seq !== elfSeq) return;
        if (!resp.ok) {
          renderElfError("Could not load /assets/vault_v1.so (HTTP " + resp.status + ")");
          return;
        }
        const buf = await resp.arrayBuffer();
        if (seq !== elfSeq) return;
        inspectElfBytes(new Uint8Array(buf), "vault_v1.so");
      } catch (err) {
        if (seq === elfSeq) renderElfError("Could not load /assets/vault_v1.so: " + (err.message || err));
      }
    });
  }
  if (dropzone) {
    dropzone.addEventListener("click", () => fileInput && fileInput.click());
    dropzone.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        if (fileInput) fileInput.click();
      }
    });
    dropzone.addEventListener("dragover", (ev) => {
      ev.preventDefault();
      dropzone.classList.add("dragover");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
    dropzone.addEventListener("drop", (ev) => {
      ev.preventDefault();
      dropzone.classList.remove("dragover");
      if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0]) {
        handleFile(ev.dataTransfer.files[0]);
      }
    });
  }

  // .rsvm Playground
  const editor = document.getElementById("pg-editor");
  const compileBtn = document.getElementById("pg-compile-btn");
  if (editor) {
    editor.value = PRESETS.vault;
    editor.addEventListener("keydown", (ev) => {
      if ((ev.metaKey || ev.ctrlKey) && ev.key === "Enter") {
        ev.preventDefault();
        runPlaygroundCompile();
      }
    });
  }
  if (compileBtn) {
    compileBtn.addEventListener("click", () => runPlaygroundCompile());
  }
  const pgResetBtn = document.getElementById("pg-reset-btn");
  if (pgResetBtn) pgResetBtn.addEventListener("click", resetPlayground);
  if (editor) {
    syncPlaygroundPreset("vault");
    editor.addEventListener("input", () => {
      const key = Object.keys(PRESETS).find((k) => PRESETS[k] === editor.value) || "";
      syncPlaygroundPreset(key);
    });
  }
  document.querySelectorAll("[data-pg-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const key = btn.getAttribute("data-pg-preset");
      if (editor && PRESETS[key]) {
        editor.value = PRESETS[key];
        syncPlaygroundPreset(key);
        runPlaygroundCompile();
      }
    });
  });
  document.querySelectorAll("[data-pg-out]").forEach((tab) => {
    tab.addEventListener("click", () => {
      activePgOutTab = tab.getAttribute("data-pg-out");
      document.querySelectorAll("[data-pg-out]").forEach((t) => {
        t.setAttribute("aria-selected", t === tab ? "true" : "false");
      });
      renderPlaygroundOutput();
    });
  });
  // Open the tab selected by the URL after initializing all workbench controls.
  if (applyHashRoute()) {
    const observers = [];
    const events = ["wheel", "touchstart", "pointerdown", "keydown"];
    let timer = null;
    const adjust = () => {
      const route = currentHashRoute();
      if (route) scrollToRoute(route);
    };
    const stop = () => {
      observers.forEach((observer) => observer.disconnect());
      events.forEach((name) => window.removeEventListener(name, stop));
      window.removeEventListener("load", adjust);
      if (timer) clearTimeout(timer);
      stopInitialRouteAdjustment = () => {};
    };
    stopInitialRouteAdjustment = stop;
    events.forEach((name) => window.addEventListener(name, stop, { passive: true }));
    window.addEventListener("load", adjust);
    if (typeof ResizeObserver !== "undefined") {
      const observer = new ResizeObserver(adjust);
      observers.push(observer);
      [".hero", "#live-audit-result"].forEach((selector) => {
        const el = document.querySelector(selector);
        if (el) observer.observe(el);
      });
    }
    timer = setTimeout(stop, 5000);
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", initWorkbench);
} else {
  initWorkbench();
}
