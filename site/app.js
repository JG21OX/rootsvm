/* RootSVM Trust Scorecard — renders site/data/scorecard.json. No dependencies. */
(function () {
  "use strict";

  const GAPS = ["BytecodeEquivalent", "SourceLevel", "ModelOnly", "None"];
  const PAGE_SIZE = 21;
  const state = { view: "programs", pq: "all", q: "", open: {}, page: 1, showAll: false, openMints: {} };

  function authorityKindOf(p) {
    let ua = p.upgrade_authority || {};
    if (ua.status === "immutable") return "immutable";
    let q = pqOf(p);
    const posture = q && q.upgrade_authority_posture;
    if (posture === "pda_or_off_curve_authority" || ua.key_kind === "off_curve_pda") return "off_curve";
    if (posture === "ed25519_upgradeable" || ua.key_kind === "on_curve_ed25519") return "ed25519";
    return ua.status === "upgradeable" ? "ed25519" : "immutable";
  }

  function postureLabel(posture) {
    if (posture === "immutable") return "Immutable";
    if (posture === "ed25519_upgradeable") return "On-curve Ed25519";
    if (posture === "pda_or_off_curve_authority") return "Off-curve (PDA / multisig)";
    return posture || "unknown";
  }

  function pqOf(p) { return p.post_quantum || null; }
  function pqMatches(q, value) {
    if (!q) return false;
    if (value === "immutable_ecc_locked") return !!q.immutable_ecc_locked;
    if (value === "bn254_exposed") return !!q.bn254_exposed;
    return q.status === value;
  }

  let data = null;
  let programs = [];
  let mintsData = null;
  let mints = [];

  function esc(v) {
    return String(v == null ? "" : v)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }
  function fmtInt(n) { return Number(n).toLocaleString("en-US"); }
  function short(a, head, tail) {
    a = String(a || "");
    head = head || 4; tail = tail || 4;
    return a.length > head + tail + 1 ? a.slice(0, head) + "…" + a.slice(-tail) : a;
  }
  function $(id) { return document.getElementById(id); }

  function copyBtn(value, label) {
    return '<button type="button" class="copy" data-copy="' + esc(value) + '" aria-label="Copy ' + esc(label || "value") + '">Copy</button>';
  }
  function val(value, label, opts) {
    opts = opts || {};
    const shown = opts.short ? short(value, 6, 6) : value;
    return '<span class="val"><code title="' + esc(value) + '">' + esc(shown) + "</code>" + copyBtn(value, label) + "</span>";
  }

  /* ---------- data shaping ---------- */
  function flatten(d) {
    const out = [];
    (d.reports || []).forEach(function (r) {
      (r.programs || []).forEach(function (p) {
        const findings = p.warnings || [];
        out.push({
          project: r.name || r.manifest || "Unnamed",
          slot: r.slot,
          p: p,
          warnings: findings.filter(function (w) { return w.severity === "warning"; }).length,
          info: findings.filter(function (w) { return w.severity === "info"; }).length,
          gap: (p.gap && p.gap.class) || "None"
        });
      });
    });
    out.sort(comparePrograms);
    return out;
  }

  function comparePrograms(x, y) {
    let a = x.p;
    const b = y.p;
    const aAddress = a.address || a.program || "";
    const bAddress = b.address || b.program || "";
    const byName = (a.name || aAddress).localeCompare(b.name || bAddress, undefined, { sensitivity: "base", numeric: true });
    if (byName !== 0) return byName;
    return aAddress < bAddress ? -1 : aAddress > bAddress ? 1 : 0;
  }

  /* ---------- header / KPIs ---------- */
  function renderGenerated() {
    const g = data.generated_at || {};
    const slots = (data.reports || []).map(function (r) {
      return esc(r.name || r.manifest) + " <b>" + esc(fmtInt(r.slot)) + "</b>";
    }).join(" · ");
    $("generated").innerHTML =
      "Snapshot <b>" + esc(g.utc || "") + "</b> UTC · <b>" + esc(g.local || "") + "</b> " + esc(g.local_zone || "") +
      '<details class="slot-details"><summary>Finalized slots by source</summary><span class="slot-list">' + slots + "</span></details>";
  }

  function kpi(label, value, sub, cls) {
    return '<div class="kpi ' + (cls || "") + '"><div class="k-label">' + esc(label) + '</div><div class="k-value">' + value +
      '</div><div class="k-sub">' + sub + "</div></div>";
  }

  function kpiChip(label, value, pq, cls) {
    return '<a class="kpi-chip ' + (cls || "") + '" href="#scorecard" data-registry-pq="' + esc(pq) + '">' +
      '<span class="kpi-chip-value">' + esc(value) + '</span><span class="kpi-chip-label">' + esc(label) + "</span></a>";
  }

  function renderKpis() {
    const total = programs.length;
    const pqReady = programs.filter(function (x) { let q = pqOf(x.p); return q && q.status === "pq_ready"; }).length;
    const pqExposed = programs.filter(function (x) { let q = pqOf(x.p); return q && q.status === "upgrade_authority_exposed"; }).length;
    const pqEcc = programs.filter(function (x) { let q = pqOf(x.p); return q && q.status === "ecc_bytecode"; }).length;
    let html =
      '<span class="kpi-strip-title">Mainnet Registry</span>' +
      kpiChip("Programs", fmtInt(total), "all", "") +
      kpiChip("PQ Ready", fmtInt(pqReady), "pq_ready", "ok") +
      kpiChip("Authority Exposed", fmtInt(pqExposed), "upgrade_authority_exposed", "warn") +
      kpiChip("ECC Bytecode", fmtInt(pqEcc), "ecc_bytecode", "ecc");
    if ($("registry-kpis")) $("registry-kpis").innerHTML = html;
  }

  /* ---------- filters ---------- */
  function visible() {
    let q = state.q.trim().toLowerCase();
    return programs.filter(function (x) {
      if (state.pq !== "all" && !pqMatches(pqOf(x.p), state.pq)) return false;
      if (q) {
        const hay = ((x.p.name || "") + " " + (x.p.program || "") + " " + (x.p.programdata || "")).toLowerCase();
        if (hay.indexOf(q) < 0) return false;
      }
      return true;
    });
  }

  /* ---------- table ---------- */
  function authorityPill(p) {
    let ua = p.upgrade_authority || {};
    if (ua.status === "immutable") return '<span class="pill ok-pill">Immutable</span>';
    if (ua.status === "upgradeable") {
      let kind = authorityKindOf(p);
      if (kind === "off_curve") {
        return '<span class="pill warn-pill" title="Off-curve PDA / multisig: ' + esc(ua.authority || "") + '">Off-curve / PDA</span>';
      }
      return '<span class="pill bad-pill" title="On-curve Ed25519 key: ' + esc(ua.authority || "") + '">Ed25519 key</span>';
    }
    return '<span class="pill neutral-pill">' + esc(ua.status || "unknown") + "</span>";
  }

  function sourceTag(source) {
    if (!source) return "";
    let label = source.indexOf("Lean") >= 0 ? "Lean" : source.indexOf("solana-verify") >= 0 ? "solana-verify" : source;
    return '<span class="src-tag">' + esc(label) + "</span>";
  }

  function expectedPill(p) {
    let e = p.expected_hash;
    if (!e) return '<span class="pill neutral-pill">not checked</span>';
    if (e.matched) return '<span class="pill ok-pill">match · ' + esc(e.result) + "</span>";
    return '<span class="pill bad-pill">mismatch</span>';
  }

  function hashPill(p) {
    let v = p.verified_build;
    if (v) {
      if (v.status === "match") {
        return '<span class="pill ok-pill vb-pill">Verified Match' + sourceTag(v.source) + "</span>";
      }
      if (v.status === "mismatch") {
        return '<span class="pill bad-pill vb-pill">Mismatch' + sourceTag(v.source) + "</span>";
      }
      if (p.expected_hash) return expectedPill(p);
      if (v.status === "unavailable") return '<span class="pill warn-pill">Lookup unavailable</span>';
      return '<span class="pill neutral-pill">No verified build</span>';
    }
    return expectedPill(p);
  }

  function columnMatch(p) {
    let v = p.verified_build;
    if (v && (v.status === "match" || v.status === "mismatch")) return v.status === "match";
    if (p.expected_hash) return p.expected_hash.matched === true;
    return null;
  }

  function pqPill(p) {
    let q = pqOf(p);
    if (!q) return '<span class="pill neutral-pill">not assessed</span>';
    let title = "Upgrade authority posture: " + q.upgrade_authority_posture +
      " · ECC syscalls: " + ((q.ecc_syscalls || []).join(", ") || "none") +
      " · ECC precompiles: " + ((q.ecc_precompiles || []).join(", ") || "none") +
      " · Hash/PQ syscalls: " + ((q.hash_syscalls || []).join(", ") || "none");
    if (q.status === "pq_ready") return '<span class="pill pq-ready" title="' + esc(title) + '">PQ Ready</span>';
    if (q.status === "upgrade_authority_exposed") return '<span class="pill pq-exposed" title="' + esc(title) + '">Authority Exposed</span>';
    let pill = q.status === "ecc_bytecode"
      ? '<span class="pill pq-ecc" title="' + esc(title) + '">ECC Bytecode</span>'
      : '<span class="pill neutral-pill">' + esc(q.status) + "</span>";
    if (q.immutable_ecc_locked) pill += ' <span class="pill pq-locked" title="Immutable ECC (cannot migrate)">Immutable ECC</span>';
    if (q.bn254_exposed) pill += ' <span class="pill pq-bn254" title="BN254 (alt_bn128) quantum-vulnerable; near-term classical weakness claims are disputed">BN254</span>';
    return pill;
  }

  function pqList(names) {
    if (!names || !names.length) return '<span class="muted">none</span>';
    return names.map(function (n) { return "<code>" + esc(n) + "</code>"; }).join(", ");
  }

  function pqStatusText(status) {
    if (status === "pq_ready") return "PQ Ready";
    if (status === "upgrade_authority_exposed") return "Authority Exposed";
    if (status === "ecc_bytecode") return "ECC Bytecode";
    return status || "not assessed";
  }

  function pqCard(p) {
    let q = pqOf(p);
    if (!q) return "";
    const fallbackNote = q.status === "pq_ready"
      ? "Immutable bytecode with no elliptic-curve syscall imports and no embedded ECC precompile or ZK ElGamal Proof program IDs. Does not cover caller Ed25519 signers, fee payers, or uninspected CPI targets."
      : q.status === "ecc_bytecode"
      ? "The deployed ELF contains quantum-vulnerable elliptic-curve verification."
      : q.upgrade_authority_posture === "pda_or_off_curve_authority"
      ? "No elliptic-curve syscall imports; the program is upgradeable by an off-curve authority (PDA, multisig, or governance account with no Ed25519 private key)."
      : "No elliptic-curve syscall imports; the program remains upgradeable by an on-curve Ed25519 upgrade authority until revoked, moved to a PDA-controlled multisig or smart account, a typed-signer address, or covered by a PQ Key Registry registration once deployed.";
    let note = q.summary || fallbackNote;
    return '<div class="d-card"><h4>Post-Quantum Readiness</h4><dl class="kv">' +
      "<dt>Status</dt><dd>" + pqPill(p) + ' <span class="muted small mono">' + esc(q.status) + "</span></dd>" +
      "<dt>Upgrade authority posture</dt><dd>" + esc(postureLabel(q.upgrade_authority_posture)) + ' <span class="muted small mono">' + esc(q.upgrade_authority_posture) + "</span></dd>" +
      "<dt>ECC syscalls</dt><dd>" + pqList(q.ecc_syscalls) + "</dd>" +
      "<dt>ECC precompiles</dt><dd>" + pqList(q.ecc_precompiles) + "</dd>" +
      "<dt>ZK ElGamal Proof</dt><dd>" + (q.uses_zk_elgamal_proof ? "embedded" : "not detected") + "</dd>" +
      "<dt>Instructions sysvar</dt><dd>" + (q.uses_instructions_sysvar ? "referenced (informational)" : "not detected") + "</dd>" +
      "<dt>Hash / PQ syscalls</dt><dd>" + pqList(q.hash_syscalls) + "</dd>" +
      '<dt>SIMD-0579 (Idea) <code>sol_keccak_p1600</code></dt><dd>' + (q.uses_keccak_p1600 ? "imported" : "not imported") + "</dd>" +
      '<dt><code>sol_sha512</code></dt><dd>' + (q.uses_sha512 ? "imported" : "not imported") + "</dd>" +
      "<dt>Immutable ECC (cannot migrate)</dt><dd>" + (q.immutable_ecc_locked ? "yes" : "no") + "</dd>" +
      "<dt>BN254 (<code>alt_bn128</code>)</dt><dd>" + (q.bn254_exposed ? "exposed (classical weakness disputed)" : "not exposed") + "</dd>" +
      '</dl><p class="note">' + esc(note) + "</p>" + "</div>";
  }

  function gapPill(g) {
    const cls = GAPS.indexOf(g) >= 0 ? g : "None";
    return '<span class="pill gap-' + cls + '">' + esc(g) + "</span>";
  }

  function rowHtml(x) {
    let p = x.p;
    let id = p.program;
    let open = !!state.open[id];
    let html = '<tr class="row' + (open ? " open" : "") + '" data-id="' + esc(id) + '">' +
      '<td class="col-expand"><button type="button" class="chev" aria-expanded="' + open + '" aria-label="Toggle details for ' + esc(p.name || id) + '">▶</button></td>' +
      '<td class="cell-name"><span class="pname">' + esc(p.name || "(unnamed)") + '</span><span class="proj">' + esc(x.project) + "</span></td>" +
      '<td data-label="Address"><span class="addr"><code class="mono" title="' + esc(id) + '">' + esc(short(id, 4, 4)) + "</code>" + copyBtn(id, "program address") + "</span></td>" +
      '<td data-label="Upgrade authority">' + authorityPill(p) + "</td>" +
      '<td data-label="PQ readiness">' + pqPill(p) + "</td>" +
      '<td data-label="Expected hash">' + hashPill(p) + "</td>" +
      '<td class="num" data-label="Receipts">' + fmtInt(p.receipt_count || 0) + "</td>" +
      '<td data-label="Gap">' + gapPill(x.gap) + "</td>" +
      '<td class="num" data-label="Warnings"><span class="warn-count ' + (x.warnings ? "has" : "zero") + '">' + x.warnings + "</span></td>" +
      "</tr>";
    if (open) {
      html += '<tr class="detail"><td colspan="9">' + detailHtml(x) + "</td></tr>";
    }
    return html;
  }

  function pageCount(total) {
    if (state.showAll || total === 0) return 1;
    return Math.max(1, Math.ceil(total / PAGE_SIZE));
  }

  function renderPager(total) {
    const status = $("pager-status");
    const prev = $("pager-prev");
    const next = $("pager-next");
    const all = $("pager-all");
    if (!status) return;
    if (!total) {
      status.textContent = "Showing 0 of 0";
    } else if (state.showAll) {
      status.textContent = "Showing 1–" + total + " of " + total;
    } else {
      let start = (state.page - 1) * PAGE_SIZE + 1;
      const end = Math.min(total, state.page * PAGE_SIZE);
      status.textContent = "Showing " + start + "–" + end + " of " + total;
    }
    let pages = pageCount(total);
    if (prev) prev.disabled = state.showAll || state.page <= 1;
    if (next) next.disabled = state.showAll || state.page >= pages;
    if (all) {
      all.textContent = state.showAll ? "10 / page" : "Show all";
      all.setAttribute("aria-pressed", state.showAll ? "true" : "false");
    }
  }

  function syncRegistryReset() {
    const btn = $("registry-reset-btn");
    if (!btn) return;
    const search = $("search");
    let active = state.q !== "" || (search && search.value !== "") ||
      state.pq !== "all" || state.showAll;
    btn.hidden = !active;
  }

  function renderRows() {
    syncRegistryReset();
    const list = visible();
    let pages = pageCount(list.length);
    if (state.page > pages) state.page = pages;
    if (state.page < 1) state.page = 1;
    if (state.view === "programs") $("result-count").textContent = list.length + " of " + programs.length + " programs";
    renderPager(list.length);
    if (!list.length) {
      $("rows").innerHTML = '<tr><td colspan="9" class="empty">No programs match these filters.</td></tr>';
      return;
    }
    let pageList = list;
    if (!state.showAll) {
      let start = (state.page - 1) * PAGE_SIZE;
      pageList = list.slice(start, start + PAGE_SIZE);
    }
    $("rows").innerHTML = pageList.map(rowHtml).join("");
  }

  function resetPage() { state.page = 1; }

  /* ---------- detail ---------- */
  function authorityStatus(a) {
    if (!a) return '<span class="pill neutral-pill">unknown</span>';
    if (a.status === "active") return '<span class="pill warn-pill">active</span> ' + val(a.authority, "authority");
    if (a.status === "revoked") return '<span class="pill ok-pill">revoked</span>';
    return '<span class="pill neutral-pill">' + esc(a.status) + "</span>";
  }

  function deploymentCard(p) {
    let ua = p.upgrade_authority || {};
    const uaText = ua.status === "upgradeable" ? authorityPill(p) + " " + val(ua.authority, "upgrade authority") : authorityPill(p);
    const opt = p.authority_option_byte;
    let note = "";
    if (p.leftover_authority_bytes) {
      note = opt === 0
        ? "Option byte 0 marks the program immutable; the leftover bytes 13..45 still hold " + esc(p.leftover_authority_bytes) + ", which grants no upgrade rights."
        : "Leftover authority bytes 13..45: " + esc(p.leftover_authority_bytes) + ".";
    } else if (opt === 0) {
      note = "Option byte 0 marks the program immutable and grants no upgrade rights.";
    }
    return '<div class="d-card"><h4>Deployment</h4><dl class="kv">' +
      "<dt>Program</dt><dd>" + val(p.program, "program address") + "</dd>" +
      "<dt>ProgramData</dt><dd>" + val(p.programdata, "ProgramData address") + "</dd>" +
      "<dt>Last deployed slot</dt><dd class=\"mono\">" + esc(fmtInt(p.last_deploy_slot)) + "</dd>" +
      "<dt>Upgrade authority</dt><dd>" + uaText + "</dd>" +
      "<dt>Authority option byte</dt><dd class=\"mono\">" + esc(opt) + "</dd>" +
      (p.leftover_authority_bytes ? "<dt>Bytes 13..45</dt><dd>" + val(p.leftover_authority_bytes, "leftover authority bytes") + "</dd>" : "") +
      (p.programdata_len != null ? "<dt>ProgramData length</dt><dd class=\"mono\">" + esc(fmtInt(p.programdata_len)) + " bytes</dd>" : "") +
      "</dl>" + (note ? '<p class="note">' + note + "</p>" : "") + "</div>";
  }

  function hashesCard(p) {
    const h = p.hashes || {};
    let e = p.expected_hash;
    let html = '<div class="d-card"><h4>ProgramData SHA-256</h4>';
    html += '<div class="hash"><div class="h-label"><span>Padded SHA-256</span><span class="mono">' + esc(fmtInt(h.padded_len)) + " bytes</span>" +
      (e && e.matched && (e.result === "padded" || e.result === "both") ? '<span class="pill ok-pill">expected hash</span>' : "") +
      "</div><div class=\"val\"><code>" + esc(h.padded_sha256) + "</code>" + copyBtn(h.padded_sha256, "padded SHA-256") + "</div></div>";
    html += '<div class="hash"><div class="h-label"><span>Stripped SHA-256</span><span class="mono">' + esc(fmtInt(h.stripped_len)) + " bytes</span>" +
      (e && e.matched && (e.result === "stripped" || e.result === "both") ? '<span class="pill ok-pill">expected hash</span>' : "") +
      "</div><div class=\"val\"><code>" + esc(h.stripped_sha256) + "</code>" + copyBtn(h.stripped_sha256, "stripped SHA-256") + "</div></div>";
    if (e) {
      html += '<div class="hash"><div class="h-label"><span>Expected SHA-256</span>' + expectedPill(p) +
        '</div><div class="val"><code>' + esc(e.expected_sha256) + "</code>" + copyBtn(e.expected_sha256, "expected SHA-256") + "</div></div>";
    }
    html += verifiedBuildHtml(p);
    return html + "</div>";
  }

  function digestLabel(d) {
    return ({
      padded: "padded SHA-256",
      stripped: "stripped SHA-256",
      elf_extent: "ELF extent SHA-256",
      padded_and_stripped: "padded and stripped SHA-256"
    })[d] || d || "";
  }

  function safeUrl(u) {
    const value = String(u || "");
    if (!/^https:\/\//i.test(value)) return "";
    try {
      const parsed = new URL(value);
      if (parsed.protocol !== "https:" || parsed.username || parsed.password) return "";
    } catch (e) {
      return "";
    }
    return value;
  }

  function verifiedBuildHtml(p) {
    let v = p.verified_build;
    if (!v) return "";
    let html = '<div class="hash vb"><div class="h-label"><span>Verified build</span>' + hashPill(p) + "</div>";
    html += '<dl class="kv">';
    if (v.source) html += "<dt>Source</dt><dd>" + esc(v.source) + "</dd>";
    if (v.verified_hash) {
      html += "<dt>Verified build hash</dt><dd>" + val(v.verified_hash, "verified build hash") +
        (v.matched_digest ? ' <span class="muted small">equals the live ' + esc(digestLabel(v.matched_digest)) + "</span>" : "") + "</dd>";
    }
    const repo = safeUrl(v.repo_url);
    if (repo) {
      html += '<dt>Repository</dt><dd><a href="' + esc(repo) + '" target="_blank" rel="noopener noreferrer">' + esc(repo) + "</a></dd>";
    }
    if (v.commit) html += "<dt>Commit</dt><dd>" + val(v.commit, "commit") + "</dd>";
    if (v.last_verified_at) html += "<dt>Last verified</dt><dd class='mono'>" + esc(String(v.last_verified_at).replace("T", " ")) + " UTC</dd>";
    if (v.receipt_id) html += "<dt>Lean Client receipt</dt><dd>" + val(v.receipt_id, "receipt id", { short: true }) + "</dd>";
    const o = v.osec;
    if (o) {
      html += "<dt>solana-verify status</dt><dd>" + (o.is_verified ? '<span class="pill ok-pill">verified</span>' : '<span class="pill neutral-pill">not verified</span>') + "</dd>";
      if (o.on_chain_hash) {
        html += "<dt>solana-verify on-chain hash</dt><dd>" + val(o.on_chain_hash, "solana-verify on-chain hash") +
          (o.on_chain_hash_matches ? ' <span class="muted small">equals the live ' + esc(digestLabel(o.on_chain_hash_matches)) + "</span>" : ' <span class="muted small">differs from the live digests</span>') + "</dd>";
      }
    }
    const lh = v.lean_receipt_hashes || [];
    if (lh.length && v.source !== "Lean Client receipt") {
      html += "<dt>Lean receipt build hashes</dt><dd>" + lh.map(function (x) {
        return '<span class="mono">' + esc(short(x.build_hash, 8, 8)) + "</span> " +
          (x.matches_live ? '<span class="pill ok-pill">matches live</span>' : '<span class="pill bad-pill">differs</span>');
      }).join("<br>") + "</dd>";
    } else if (lh.length > 1) {
      html += "<dt>Lean receipt build hashes</dt><dd>" + lh.map(function (x) {
        return '<span class="mono" title="' + esc(x.build_hash) + '">' + esc(short(x.build_hash, 8, 8)) + "</span> " +
          (x.matches_live ? '<span class="pill ok-pill">matches live</span>' : '<span class="pill bad-pill">differs</span>');
      }).join("<br>") + "</dd>";
    }
    html += "</dl>";
    if (!v.source && v.status === "unverified") {
      html += '<p class="note">No verified build is published for this program on OtterSec solana-verify, and no attributed Lean Client receipt records a build hash.</p>';
    }
    if (v.note) html += '<p class="note">' + esc(v.note) + "</p>";
    return html + "</div>";
  }

  function elfCard(p) {
    const elf = p.elf;
    if (!elf) return "";
    const ver = typeof elf.sbpf_version === "string" ? elf.sbpf_version : JSON.stringify(elf.sbpf_version);
    const caps = '<div class="cap-row">' +
      '<span class="pill plain ' + (elf.cpi_capable ? "warn-pill" : "ok-pill") + '">CPI: ' + (elf.cpi_capable ? "capable" : "none") + "</span>" +
      '<span class="pill plain ' + (elf.uses_panic ? "neutral-pill" : "ok-pill") + '">panic: ' + (elf.uses_panic ? "yes" : "no") + "</span>" +
      '<span class="pill plain neutral-pill">crypto: ' + (elf.uses_crypto_syscalls ? "yes" : "no") + "</span>" +
      ((elf.unknown_syscalls && elf.unknown_syscalls.length)
        ? '<span class="pill plain bad-pill">unknown: ' + esc(elf.unknown_syscalls.length) + "</span>"
        : '<span class="pill plain ok-pill">0 unknown</span>') +
      "</div>";
    const chips = (elf.syscalls || []).map(function (s) {
      let label = s.name || s.hash;
      let title = (s.name ? s.name + " (" + s.hash + ")" : s.hash) + " · " + s.category + " · " + s.call_sites + " call site(s)";
      return '<span class="syscall-chip cat-' + esc(s.category) + '" title="' + esc(title) + '">' +
        '<code>' + esc(label) + "</code>" +
        '<span class="syscall-meta">' + esc(s.category) + (s.call_sites ? " ×" + esc(s.call_sites) : "") + "</span>" +
        "</span>";
    }).join("");
    return '<div class="d-card wide"><h4>sBPF ELF &amp; Syscalls (' + esc(fmtInt(elf.syscall_count || 0)) + ")</h4>" +
      '<div class="elf-top">' +
      '<dl class="kv elf-kv">' +
      '<dt>sBPF version</dt><dd class="mono">' + esc(ver) + "</dd>" +
      '<dt>ELF extent</dt><dd class="mono">' + esc(fmtInt(elf.elf_bytes)) + ' bytes <span class="muted">(' + esc(fmtInt(elf.trailing_zero_bytes || 0)) + " trailing zero bytes)</span></dd>" +
      '<dt>.text size</dt><dd class="mono">' + esc(fmtInt(elf.text_bytes)) + " bytes</dd>" +
      "</dl>" + caps + "</div>" +
      (chips ? '<div class="syscall-list">' + chips + "</div>" : '<p class="muted small">No syscalls detected.</p>') +
      "</div>";
  }

  function receiptsCard(p) {
    const lc = p.lean_client || {};
    const rs = lc.receipts || [];
    let html = '<div class="d-card wide"><h4>Lean Client receipts (' + fmtInt(p.receipt_count || 0) + ")</h4>";
    html += '<div class="val">' + gapPill((p.gap && p.gap.class) || "None") +
      ' <span class="muted small">— ' + (lc.listed ? "listed in the Lean Client directory" : "not listed in the Lean Client directory") + "</span></div>";
    const reasons = (p.gap && p.gap.reasons) ? p.gap.reasons : [];
    if (reasons.length) {
      html += '<ul class="reasons">' + reasons.map(function (r) { return "<li>" + esc(r) + "</li>"; }).join("") + "</ul>";
    }
    if (!rs.length) {
      if (!reasons.length) {
        html += '<p class="empty">No Lean Client receipts are attributed to this exact program address.</p>';
      }
    } else {
      html += '<div class="sub-wrap"><table class="sub-table"><thead><tr><th>Receipt ID</th><th>Subject</th><th>State</th><th>Build binding</th><th>Flags</th><th>Title</th></tr></thead><tbody>';
      rs.forEach(function (r) {
        const decodedMap = {};
        (r.decoded_flags || []).forEach(function (d) { decodedMap[d.raw] = d; });
        const flags = (r.flags || []).map(function (f) {
          const d = decodedMap[f];
          if (d && d.syscalls && d.syscalls.length) {
            return d.syscalls.map(function (s) {
              const lbl = s.syscall ? s.hash + ' <span class="flag-decoded">' + esc(s.syscall) + "</span>" : esc(s.hash);
              return '<span class="flag" title="UNMODELLED_SYSCALL:' + esc(s.hash + (s.syscall ? " → " + s.syscall : "")) + '">' + lbl + "</span>";
            }).join(" ");
          }
          return '<span class="flag">' + esc(f) + "</span>";
        }).join(" ");
        html += "<tr>" +
          '<td><span class="addr"><code class="mono" title="' + esc(r.id) + '">' + esc(short(r.id, 8, 6)) + "</code>" + copyBtn(r.id, "receipt ID") + "</span></td>" +
          '<td class="mono">' + esc(r.subject || "—") + "</td>" +
          '<td><span class="pill ' + (r.state === "accepted" ? "ok-pill" : "neutral-pill") + '">' + esc(r.state || "—") + "</span></td>" +
          '<td class="mono">' + esc(r.build_binding || "—") + "</td>" +
          "<td>" + (flags || '<span class="muted">—</span>') + "</td>" +
          "<td>" + esc(r.title || "") + "</td>" +
          "</tr>";
      });
      html += "</tbody></table></div>";
    }
    const ex = lc.excluded_receipts || [];
    if (ex.length) html += '<p class="note">' + ex.length + " receipt(s) were excluded from attribution to this address.</p>";
    (lc.notes || []).forEach(function (n) { html += '<p class="note">' + esc(typeof n === "string" ? n : JSON.stringify(n)) + "</p>"; });
    return html + "</div>";
  }

  function mintsCard(p) {
    const ms = p.mints || [];
    if (!ms.length) return "";
    let html = '<div class="d-card wide"><h4>SPL Token mint &amp; metadata</h4>';
    ms.forEach(function (m) {
      const md = m.metadata;
      const mintActive = m.mint_authority && m.mint_authority.status === "active";
      html += '<div class="mint-block"><dl class="kv">' +
        "<dt>Mint</dt><dd>" + val(m.mint, "mint address") + (m.token_program ? ' <span class="muted small">' + esc(m.token_program) + "</span>" : "") + "</dd>" +
        '<dt>Mint authority</dt><dd' + (mintActive ? ' class="alert"' : "") + ">" + authorityStatus(m.mint_authority) +
        (mintActive ? ' <span class="small warn-note">⚠ active: new tokens can still be minted</span>' : "") + "</dd>" +
        "<dt>Freeze authority</dt><dd>" + authorityStatus(m.freeze_authority) + "</dd>" +
        "<dt>Supply</dt><dd class=\"mono\">" + esc(fmtInt(m.supply)) + ' <span class="muted">(raw units)</span>' +
        (m.decimals != null ? ' · ' + esc(supplyUi(m.supply, m.decimals)) + ' <span class="muted">(' + esc(m.decimals) + " decimals)</span>" : "") + "</dd>";
      if (m.metadata_address) html += "<dt>Metadata account</dt><dd>" + val(m.metadata_address, "metadata address") + "</dd>";
      if (md) {
        html += "<dt>Name / symbol</dt><dd>" + esc(md.name) + " / " + esc(md.symbol) + "</dd>" +
          "<dt>Update authority</dt><dd>" + val(md.update_authority, "metadata update authority") + "</dd>" +
          '<dt>Mutability</dt><dd' + (md.is_mutable ? ' class="alert"' : "") + ">" +
          (md.is_mutable ? '<span class="pill warn-pill">mutable</span>' : '<span class="pill ok-pill">immutable</span>') + "</dd>";
      } else if (m.metadata_note) {
        html += "<dt>Metadata</dt><dd>" + esc(m.metadata_note) + "</dd>";
      }
      html += "</dl></div>";
    });
    return html + "</div>";
  }

  function supplyUi(supply, decimals) {
    let s = String(supply);
    if (!decimals) return s;
    while (s.length <= decimals) s = "0" + s;
    const whole = s.slice(0, s.length - decimals).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
    return whole + "." + s.slice(s.length - decimals);
  }

  function findingsCard(p) {
    const fs = p.warnings || [];
    let html = '<div class="d-card wide"><h4>Findings (' + fs.length + ")</h4>";
    if (!fs.length) return html + '<p class="muted">No findings.</p></div>';
    html += '<ul class="findings">' + fs.map(function (f) {
      return '<li><span class="pill plain sev sev-' + esc(f.severity) + '">' + esc(f.severity) + '</span><span class="code">' + esc(f.code) +
        '</span><span class="msg">' + esc(f.message) + "</span></li>";
    }).join("") + "</ul>";
    return html + "</div>";
  }

  function detailHtml(x) {
    let p = x.p;
    return '<div class="detail-inner">' +
      '<div class="detail-title"><h3>' + esc(p.name || p.program) + " <span>· " + esc(x.project) + "</span></h3>" +
      '<span class="detail-title-actions"><button type="button" class="btn-secondary prog-audit-btn" data-live-program="' + esc(p.program) + '">Audit live</button>' +
      '<a class="explorer-link" href="https://explorer.solana.com/address/' + encodeURIComponent(p.program) + '" target="_blank" rel="noopener noreferrer">Open in Solana Explorer ↗</a>' +
      '<span class="muted small mono">audited at finalized slot ' + esc(fmtInt(x.slot)) + "</span></span></div>" +
      '<div class="d-grid">' + deploymentCard(p) + hashesCard(p) + pqCard(p) + elfCard(p) + receiptsCard(p) + mintsCard(p) + findingsCard(p) + "</div></div>";
  }

  /* ---------- copy ---------- */
  let toastTimer;
  function toast(msg) {
    const t = $("toast");
    t.textContent = msg;
    t.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.classList.remove("show"); }, 1400);
  }
  function fallbackCopy(text) {
    const ta = document.createElement("textarea");
    ta.value = text; ta.setAttribute("readonly", "");
    ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    document.body.removeChild(ta);
    return ok;
  }
  function doCopy(btn) {
    const text = btn.getAttribute("data-copy") || "";
    const done = function () {
      const old = btn.textContent;
      btn.textContent = "Copied"; btn.classList.add("done");
      setTimeout(function () { btn.textContent = old; btn.classList.remove("done"); }, 1200);
      toast("Copied to clipboard");
    };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done, function () { if (fallbackCopy(text)) done(); else toast("Copy failed"); });
    } else if (fallbackCopy(text)) { done(); } else { toast("Copy failed"); }
  }


  /* ---------- mints view ---------- */
  function mintDetailHtml(m) {
    const pq = m.post_quantum || {};
    const tp = pq.token_program || {};
    const md = m.metaplex_metadata || null;
    const tpPosture = tp.upgrade_authority_posture || "";
    const tpLabel = tpPosture === "immutable" ? "Immutable" : (tpPosture === "pda_or_off_curve_authority" ? "Off-curve PDA" : tpPosture);
    const tpClass = tpPosture === "immutable" ? "ok-pill" : "neutral-pill";
    const supplyMain = esc(m.supply_ui || "0") + (m.symbol ? " " + esc(m.symbol) : "");
    const mintHref = "/mint/" + encodeURIComponent(m.address);
    const active = pq.active_authorities || [];

    function authorityHtml(role, address) {
      const a = active.find(function (x) { return x.role === role; });
      const key = a ? a.authority : address;
      if (!key) return '<span class="pill ok-pill">Revoked</span>';
      let badge = "";
      if (a) {
        const off = a.is_on_curve === false;
        badge = '<span class="pill ' + (off ? "warn-pill" : "pq-exposed") + '">' + esc(a.key_kind_label || (off ? "Off-curve / PDA" : "On-curve Ed25519")) + "</span>";
      }
      const controller = a && a.controller && a.controller.label ? '<div class="muted small">' + esc(a.controller.label) + "</div>" : "";
      return '<div class="mint-authority">' + val(key, role.toLowerCase()) + badge + "</div>" + controller;
    }

    const roles = [
      ["Mint authority", m.mint_authority],
      ["Freeze authority", m.freeze_authority],
      ["Metadata update authority", md ? md.update_authority : null]
    ];
    let authorities = roles.map(function (r) {
      return "<dt>" + esc(r[0] === "Metadata update authority" ? "Metaplex metadata update authority" : r[0]) + "</dt><dd>" + authorityHtml(r[0], r[1]) + "</dd>";
    }).join("");
    active.forEach(function (a) {
      if (!roles.some(function (r) { return r[0] === a.role; })) {
        authorities += "<dt>" + esc(a.role) + "</dt><dd>" + authorityHtml(a.role, a.authority) + "</dd>";
      }
    });

    let status = '<span class="pill neutral-pill">' + esc(pq.status || "not assessed") + "</span>";
    if (pq.status === "authority_exposed") status = '<span class="pill pq-exposed">Authority Exposed</span>';
    else if (pq.status === "pq_ready") status = '<span class="pill pq-ready">PQ Ready</span>';

    let posture = "";
    if (pq.authority_posture === "ed25519_authority_active") posture = '<span class="pill pq-exposed">' + esc(pq.on_curve_authority_count || 0) + " Ed25519</span>";
    else if (pq.authority_posture === "off_curve_authority_active") posture = '<span class="pill warn-pill">Off-curve PDA authority</span>';
    else if (pq.authority_posture === "immutable_authorities") posture = '<span class="pill pq-ready">Immutable authorities</span>';
    else if (pq.authority_posture) posture = '<span class="pill neutral-pill">' + esc(pq.authority_posture) + "</span>";

    const mutability = md
      ? (md.is_mutable ? '<span class="pill pq-exposed">Mutable</span>' : '<span class="pill pq-ready">Immutable</span>')
      : '<span class="muted">Not available</span>';
    const programId = tp.program_id || m.token_program_id || "";

    return '<div class="mint-card-detail" id="mint-detail-' + esc(m.address) + '"><div class="detail-inner">' +
      '<div class="detail-title"><h3>' + esc(m.name) + " <span>· " + esc(m.symbol) + "</span></h3>" +
      '<span class="detail-title-actions"><a class="btn-secondary prog-audit-btn" href="' + mintHref + '" data-audit-mint="' + esc(m.address) + '">Audit live</a>' +
      '<a class="explorer-link" href="https://explorer.solana.com/address/' + encodeURIComponent(m.address) + '" target="_blank" rel="noopener noreferrer">Open in Solana Explorer ↗</a>' +
      (m.rpc_slot != null ? '<span class="muted small mono">audited at finalized slot ' + esc(fmtInt(m.rpc_slot)) + "</span>" : "") +
      "</span></div>" +
      '<div class="d-grid">' +
        '<div class="d-card"><h4>Token</h4><dl class="kv">' +
          "<dt>Mint address</dt><dd>" + val(m.address, "mint address") + "</dd>" +
          "<dt>Issuer</dt><dd>" + esc(m.issuer || "—") + "</dd>" +
          "<dt>Token program</dt><dd><div class=\"mint-authority\"><span>" + esc(tp.name || m.token_program || "SPL Token") + "</span>" +
            (tpLabel ? '<span class="pill ' + tpClass + '">' + esc(tpLabel) + "</span>" : "") + "</div>" +
            (programId ? '<div class="mint-program-id">' + val(programId, "token program address") + "</div>" : "") +
            (tp.note ? '<div class="muted small mint-program-id">' + esc(tp.note) + "</div>" : "") + "</dd>" +
          "<dt>Decimals</dt><dd class=\"mono\">" + esc(m.decimals) + "</dd>" +
          "<dt>" + (m.is_native_mint ? "Native supply" : "Supply") + '</dt><dd><span class="mono">' + supplyMain + "</span>" +
            (m.supply_note ? '<div class="muted small mint-program-id">' + esc(m.supply_note) + "</div>" : "") + "</dd>" +
        "</dl></div>" +
        '<div class="d-card"><h4>Authorities &amp; Post-Quantum Posture</h4><dl class="kv mint-authority-kv">' +
          '<dt>Authority posture</dt><dd><div class="mint-authority">' + status + posture + "</div></dd>" +
          authorities +
          "<dt>Metadata mutability</dt><dd>" + mutability + "</dd>" +
        '</dl><p class="note">' + esc(pq.summary || "") + "</p></div>" +
      "</div></div></div>";
  }

  function mintCardHtml(m) {
    const open = !!state.openMints[m.address];
    const supplyMain = esc(m.supply_ui || "0") + (m.symbol ? " " + esc(m.symbol) : "");
    const supplySub = m.is_native_mint
      ? "Native · uncapped · " + esc(m.decimals) + " decimals"
      : esc(m.decimals) + " decimals";
    return '<article class="mint-card' + (open ? " open" : "") + '" data-mint="' + esc(m.address) + '">' +
      '<div class="mint-card-head">' +
        '<button type="button" class="chev" aria-expanded="' + open + '"' + (open ? ' aria-controls="mint-detail-' + esc(m.address) + '"' : "") + ' aria-label="Toggle details for ' + esc(m.name || m.address) + '">▶</button>' +
        '<div class="mint-token-cell">' +
          '<img class="mint-icon" src="' + esc(m.icon) + '" alt="' + esc(m.symbol) + ' token icon" width="36" height="36">' +
          '<span class="mint-name-row"><span class="prog-name">' + esc(m.name) + '</span> <span class="mint-symbol mono">' + esc(m.symbol) + "</span>" + (m.category ? ' <span class="mint-category">' + esc(m.category) + "</span>" : "") + "</span>" +
        "</div>" +
        '<div class="mint-card-grid">' +
          '<div class="mint-card-field"><div class="mint-field-label">Standard</div><div class="mint-field-val">' + esc(m.token_program || "SPL Token") + "</div></div>" +
          '<div class="mint-card-field"><div class="mint-field-label">' + (m.is_native_mint ? "Native Supply" : "Supply") + '</div><div class="mint-field-val mono">' + supplyMain + '</div><div class="muted small">' + supplySub + "</div></div>" +
        "</div>" +
      "</div>" +
      (open ? mintDetailHtml(m) : "") +
    "</article>";
  }

  function renderMints() {
    const container = $("mint-rows");
    if (!container) return;
    const pill = $("reg-mints-pill");
    if (pill) pill.textContent = String(mints.length);
    if (state.view === "mints") {
      $("result-count").textContent = mints.length + " of " + mints.length + " tokens";
    }
    if (!mints.length) {
      container.innerHTML = '<p class="empty">No tokens loaded.</p>';
      return;
    }
    container.innerHTML = mints.map(mintCardHtml).join("");
  }

  function viewFromHash() {
    const h = (window.location.hash || "").toLowerCase();
    if (h === "#scorecard/tokens" || h === "#tokens" || h === "#scorecard?view=tokens") return "mints";
    return "programs";
  }

  function setRegistryView(view, opts) {
    const syncHash = !opts || opts.syncHash !== false;
    state.view = view === "mints" ? "mints" : "programs";
    const isMints = state.view === "mints";
    const pView = $("reg-programs-view");
    const mView = $("reg-mints-view");
    const pTab = $("reg-tab-programs");
    const mTab = $("reg-tab-mints");
    const kpis = $("registry-kpis");
    const heading = $("registry-heading");
    const sub = $("registry-sub");
    if (pView) pView.hidden = isMints;
    if (mView) mView.hidden = !isMints;
    if (kpis) kpis.hidden = isMints;
    if (pTab) {
      pTab.setAttribute("aria-selected", isMints ? "false" : "true");
      pTab.tabIndex = isMints ? -1 : 0;
    }
    if (mTab) {
      mTab.setAttribute("aria-selected", isMints ? "true" : "false");
      mTab.tabIndex = isMints ? 0 : -1;
    }
    if (heading) heading.textContent = isMints ? "Mainnet Token Registry" : "Mainnet Program Registry";
    if (sub) {
      sub.textContent = isMints
        ? "Open a token to inspect its mint address, supply, authorities, metadata, and post-quantum readiness."
        : "Open a program to inspect its ProgramData account, SHA-256 digests, verified-build status, post-quantum readiness, Lean Client receipts, mints, and findings.";
    }
    if (syncHash && document.body.getAttribute("data-active-tab") === "registry") {
      const targetHash = isMints ? "#scorecard/tokens" : "#scorecard";
      if (window.location.hash !== targetHash) {
        try {
          window.history.replaceState(window.history.state, "", window.location.pathname + window.location.search + targetHash);
        } catch (e) {}
      }
    }
    if (isMints) {
      renderMints();
    } else if (data) {
      renderRows();
    }
  }

  function auditMintLive(address) {
    // Preserve #scorecard/tokens in history before pushing /mint/<address>
    if (window.location.hash !== "#scorecard/tokens") {
      try {
        window.history.replaceState(window.history.state, "", "/#scorecard/tokens");
      } catch (e) {}
    }
    const mainnetBtn = document.querySelector('.cluster-option[data-cluster="mainnet"]');
    if (mainnetBtn && mainnetBtn.getAttribute("aria-checked") !== "true") mainnetBtn.click();
    const input = $("live-program-input");
    const form = $("live-audit-form");
    if (input) {
      input.value = address;
      input.dispatchEvent(new Event("input", { bubbles: true }));
    }
    if (form) {
      if (typeof form.requestSubmit === "function") form.requestSubmit();
      else form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    }
  }

  /* ---------- events ---------- */
  function bind() {
    const mintRows = $("mint-rows");
    if (mintRows) {
      mintRows.addEventListener("click", function (ev) {
        const copy = ev.target.closest(".copy");
        if (copy) {
          ev.stopPropagation();
          doCopy(copy);
        }
      });
    }
    document.addEventListener("click", function (ev) {
      let copy = ev.target.closest(".copy");
      if (copy) { ev.stopPropagation(); doCopy(copy); return; }
      const regTab = ev.target.closest("[data-reg-view]");
      if (regTab) {
        setRegistryView(regTab.getAttribute("data-reg-view"));
        return;
      }
      const auditMintBtn = ev.target.closest("[data-audit-mint]");
      if (auditMintBtn) {
        if (auditMintBtn.tagName === "A" && (ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey)) return;
        ev.preventDefault();
        ev.stopPropagation();
        auditMintLive(auditMintBtn.getAttribute("data-audit-mint") || "");
        return;
      }
      const kpi = ev.target.closest("[data-registry-pq]");
      if (kpi) {
        state.pq = kpi.getAttribute("data-registry-pq") || "all";
        state.q = "";
        if ($("search")) $("search").value = "";
        resetPage();
        renderRows();
      }
      if (ev.target.closest("a")) return;
      const mintHead = ev.target.closest(".mint-card > .mint-card-head");
      if (mintHead) {
        const card = mintHead.closest(".mint-card");
        const address = card.getAttribute("data-mint");
        state.openMints[address] = !state.openMints[address];
        renderMints();
        const cards = Array.from(document.querySelectorAll("#mint-rows .mint-card"));
        const again = cards.find(function (c) { return c.getAttribute("data-mint") === address; });
        if (again) {
          const chev = again.querySelector(".chev");
          if (chev) chev.focus({ preventScroll: true });
        }
        return;
      }
      const row = ev.target.closest("tr.row");
      if (row) {
        let id = row.getAttribute("data-id");
        state.open[id] = !state.open[id];
        renderRows();
        const again = document.querySelector('tr.row[data-id="' + id + '"] .chev');
        if (again) again.focus({ preventScroll: true });
      }
    });
    $("search").addEventListener("input", function (ev) { state.q = ev.target.value; resetPage(); renderRows(); });
    if ($("registry-reset-btn")) $("registry-reset-btn").addEventListener("click", function () {
      state.pq = "all";
      state.q = "";
      state.open = {};
      state.page = 1;
      state.showAll = false;
      $("search").value = "";
      syncRegistryReset();
      if (data) renderRows();
      $("search").focus({ preventScroll: true });
    });
    if ($("pager-prev")) $("pager-prev").addEventListener("click", function () {
      if (state.page > 1) { state.page -= 1; renderRows(); }
    });
    if ($("pager-next")) $("pager-next").addEventListener("click", function () {
      state.page += 1; renderRows();
    });
    if ($("pager-all")) $("pager-all").addEventListener("click", function () {
      state.showAll = !state.showAll;
      state.page = 1;
      renderRows();
    });
  }

  function fail(msg) {
    $("generated").textContent = msg;
    $("rows").innerHTML = '<tr><td colspan="9" class="empty">' + esc(msg) + "</td></tr>";
  }

  window.addEventListener("popstate", function () {
    const h = (window.location.hash || "").toLowerCase();
    if (h === "#scorecard/tokens" || h === "#tokens" || h === "#scorecard?view=tokens") setRegistryView("mints", { syncHash: false });
    else if (h === "#scorecard" || h === "#registry") setRegistryView("programs", { syncHash: false });
  });
  window.addEventListener("hashchange", function () {
    const h = (window.location.hash || "").toLowerCase();
    if (h === "#scorecard/tokens" || h === "#tokens" || h === "#scorecard?view=tokens") setRegistryView("mints", { syncHash: false });
    else if (h === "#scorecard" || h === "#registry") setRegistryView("programs", { syncHash: false });
  });

  document.addEventListener("DOMContentLoaded", function () {
    bind();
    if (viewFromHash() === "mints") setRegistryView("mints", { syncHash: false });
    fetch("/data/scorecard.json", { cache: "no-cache" })
      .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
      .then(function (d) {
        data = d;
        programs = flatten(d);
        const tabPill = $("tab-registry-count");
        const progPill = $("reg-programs-pill");
        if (tabPill) tabPill.textContent = String(programs.length);
        if (progPill) progPill.textContent = String(programs.length);
        renderGenerated();
        renderKpis();
        renderRows();
      })
      .catch(function (e) { fail("Could not load data/scorecard.json (" + e.message + ")."); });
    const mintRegistryPromise = fetch("/data/mints.json", { cache: "no-cache" })
      .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); });
    window.RootSVMMintsSnapshot = mintRegistryPromise.catch(function () {
      return null;
    });
    mintRegistryPromise
      .then(function (md) {
        mintsData = md;
        mints = (md.mints || []).slice().sort(function (a, b) {
          return String(a.symbol || a.name || "").localeCompare(String(b.symbol || b.name || ""), undefined, { sensitivity: "base" });
        });
        renderMints();
      })
      .catch(function () {
        const tbody = $("mint-rows");
        if (tbody) tbody.innerHTML = '<p class="empty">Could not load data/mints.json.</p>';
      });
  });
})();
