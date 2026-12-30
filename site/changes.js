// Renders the registry change log from /api/v1/changes.

const rows = document.getElementById("changes-rows");
const status = document.getElementById("changes-status");

function cell(text, className, label) {
  const td = document.createElement("td");
  if (className) td.className = className;
  if (label) td.dataset.label = label;
  td.textContent = text;
  return td;
}

function message(text) {
  rows.replaceChildren();
  const tr = document.createElement("tr");
  const td = cell(text, "empty");
  td.colSpan = 5;
  tr.append(td);
  rows.append(tr);
}

function utc(iso) {
  return iso ? iso.slice(0, 16).replace("T", " ") + " UTC" : "—";
}

const FIELD_LABELS = {
  deployed_slot: "slot",
  upgrade_authority: "upgrade authority",
  mint_authority: "mint authority",
  freeze_authority: "freeze authority",
};

function shortKey(key) {
  return key ? key.slice(0, 4) + "…" + key.slice(-4) : "none";
}

function fullDescribe(value) {
  if (value === null || value === undefined) return "none";
  if (typeof value === "object") {
    return Object.entries(value)
      .map(([k, v]) => (FIELD_LABELS[k] || k) + " " + fullDescribe(v))
      .join(", ");
  }
  return String(value);
}

function shortValue(value) {
  if (value === null || value === undefined) return "none";
  const text = String(value);
  return /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(text) ? shortKey(text) : text;
}

// Renders each changed field as "label value", with the full value in the tooltip.
function valueCell(value, label) {
  const td = cell("", "mono small", label);
  td.title = fullDescribe(value);
  const entries = value !== null && typeof value === "object" ? Object.entries(value) : [["", value]];
  for (const [k, v] of entries) {
    const line = document.createElement("span");
    line.className = "change-value";
    if (k) {
      const name = document.createElement("span");
      name.className = "muted";
      name.textContent = FIELD_LABELS[k] || k;
      line.append(name);
    }
    const val = document.createElement("span");
    val.textContent = shortValue(v);
    line.append(val);
    td.append(line);
  }
  return td;
}

function entryCell(change) {
  const td = document.createElement("td");
  const link = document.createElement("a");
  link.href = "/" + change.kind + "/" + encodeURIComponent(change.address);
  link.textContent = change.name;
  const addr = document.createElement("div");
  addr.className = "mono small muted";
  addr.textContent = shortKey(change.address);
  td.title = change.address;
  td.append(link, addr);
  return td;
}

function render(data) {
  const watched = data.watched.programs + " programs and " + data.watched.mints + " mints";
  status.textContent = data.checked_at
    ? "Watching " + watched + " · Last checked " + utc(data.checked_at) + " at slot " + data.checked_slot + " · Baseline " + utc(data.baseline_at)
    : "The first daily check has not run yet.";
  if (!data.changes.length) {
    message(data.checked_at ? "No changes recorded since the baseline." : "No changes recorded yet.");
    return;
  }
  rows.replaceChildren();
  for (const change of data.changes) {
    const tr = document.createElement("tr");
    tr.append(
      cell(utc(change.detected_at), "mono small"),
      entryCell(change),
      cell(change.label),
      valueCell(change.before, "Before"),
      change.after === null ? cell("closed", "mono small", "After") : valueCell(change.after, "After")
    );
    rows.append(tr);
  }
}

fetch("/api/v1/changes?limit=500", { headers: { Accept: "application/json" } })
  .then(async (response) => {
    if (!response.ok) throw new Error("HTTP " + response.status);
    render(await response.json());
  })
  .catch(() => {
    status.textContent = "Changes could not be loaded.";
    message("Changes could not be loaded. Try again later.");
  });
