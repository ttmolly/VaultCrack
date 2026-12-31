const VIEWS = {
  vault: ["Vault", "Best copy of each network"],
  cracked: ["Cracked", "Passphrases recovered from this vault"],
  drop: ["Drop & clean", "Convert, dedupe, and keep the strongest hash"],
  notes: ["Notes", "Failures, duplicates, and what you wrote down"],
  wordlists: ["Wordlists", "Files a job is allowed to read"],
  jobs: ["Jobs", "Hashcat sessions that survive a restart"],
  map: ["Map", "Wardrive points next to the vault"],
  plugins: ["Plugins", "Local modules that see handshake metadata"],
};

const LABEL = {
  ready: "Ready",
  failed: "Failed",
  cracked: "Recovered",
  priority: "Priority",
  ignore: "Ignored",
  "duplicate-skipped": "Duplicate",
  queued: "Queued",
  running: "Running",
  pausing: "Pausing",
  paused: "Paused",
  interrupted: "Interrupted",
  exhausted: "Exhausted",
  aborted: "Stopped",
};

const PAGE = 50;

const state = {
  view: "vault",
  captures: [],
  cracked: [],
  wordlists: [],
  jobs: [],
  tools: {},
  filter: "all",
  query: "",
  since: "",
  until: "",
  noteQuery: "",
  noteKind: "",
  noteSince: "",
  noteUntil: "",
  crackQuery: "",
  crackSince: "",
  crackUntil: "",
  offset: { vault: 0, notes: 0, jobs: 0, cracked: 0 },
  totals: { vault: 0, notes: 0, jobs: 0, cracked: 0 },
  poll: null,
  map: null,
  confirmJob: null,
};

const view = document.getElementById("view");
const drawer = document.getElementById("drawer");

function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "\u0026amp;")
    .replace(/</g, "\u0026lt;")
    .replace(/>/g, "\u0026gt;")
    .replace(/"/g, "\u0026quot;")
    .replace(/'/g, "\u0026#39;");
}

function label(value) {
  return LABEL[value] || value || "—";
}

function toast(message, bad) {
  const node = document.createElement("div");
  node.className = "toast" + (bad ? " bad" : "");
  node.textContent = message;
  document.getElementById("toasts").appendChild(node);
  setTimeout(() => node.remove(), 4200);
}

async function api(path, options = {}) {
  const opts = { method: options.method || "GET" };
  if (options.body instanceof FormData) {
    opts.body = options.body;
    opts.method = options.method || "POST";
  } else if (options.body !== undefined) {
    opts.method = options.method || "POST";
    opts.headers = { "Content-Type": "application/json" };
    opts.body = JSON.stringify(options.body);
  }
  const response = await fetch(path, opts);
  let data = {};
  try { data = await response.json(); } catch (_err) { data = {}; }
  if (response.status === 423) {
    showLock(true);
    throw new Error("Vault is locked");
  }
  if (!response.ok) {
    const error = new Error(data.detail || "Request failed");
    error.status = response.status;
    throw error;
  }
  return data;
}

function showLock(exists) {
  document.getElementById("app").hidden = true;
  document.getElementById("lock").hidden = false;
  drawer.hidden = true;
  const createRow = document.getElementById("create-row");
  createRow.hidden = !!exists;
  document.getElementById("lock-copy").textContent = exists
    ? "Open the encrypted vault. A wrong password leaves it locked."
    : "No vault on this machine yet. Create one with a passphrase of at least 8 characters.";
  document.getElementById("unlock-btn").textContent = exists ? "Unlock" : "Create vault";
  if (!exists) document.getElementById("create").checked = true;
  stopPoll();
}

function showApp() {
  document.getElementById("lock").hidden = true;
  document.getElementById("app").hidden = false;
}

function toolPill() {
  const pill = document.getElementById("tool-pill");
  const hashcat = state.tools.hashcat ? "hashcat ready" : "hashcat missing";
  const hcx = state.tools.hcxpcapngtool ? "hcx ready" : "hcx missing";
  pill.textContent = `${hashcat} · ${hcx}`;
}

function go(name) {
  state.view = name;
  const [title, kicker] = VIEWS[name];
  document.getElementById("title").textContent = title;
  document.getElementById("kicker").textContent = kicker;
  document.querySelectorAll("#nav button").forEach((button) => {
    button.classList.toggle("active", button.dataset.view === name);
  });
  drawer.hidden = true;
  if (state.map) {
    state.map.remove();
    state.map = null;
  }
  renderers[name]();
}

const renderers = { vault: renderVault, cracked: renderCracked, drop: renderDrop, notes: renderNotes, wordlists: renderWordlists, jobs: renderJobs, map: renderMap, plugins: renderPlugins };

function pager(name, total, offset) {
  if (!total || total <= PAGE) return "";
  const pages = Math.ceil(total / PAGE);
  const page = Math.floor(offset / PAGE) + 1;
  return `<div class="pager">
    <button type="button" data-page="${name}" data-dir="-1" ${offset <= 0 ? "disabled" : ""}>Prev</button>
    <span class="mono">${page} / ${pages}</span>
    <button type="button" data-page="${name}" data-dir="1" ${offset + PAGE >= total ? "disabled" : ""}>Next</button>
  </div>`;
}

function captureParams() {
  const params = new URLSearchParams({
    limit: String(PAGE),
    offset: String(state.offset.vault || 0),
  });
  if (state.filter !== "all") params.set("tag", state.filter);
  if (state.query.trim()) params.set("q", state.query.trim());
  if (state.since) params.set("since", state.since);
  if (state.until) params.set("until", state.until);
  return params;
}

async function renderVault() {
  const data = await api("/api/captures?" + captureParams().toString());
  state.captures = data.captures;
  state.totals.vault = data.total;
  const counts = data.counts || { all: data.total, ready: 0, failed: 0, cracked: 0, priority: 0 };
  const chips = ["all", "ready", "priority", "cracked", "failed"].map((key) =>
    `<button type="button" data-filter="${key}" class="${state.filter === key ? "on" : ""}">${esc(label(key === "all" ? "All" : key))} ${counts[key] || 0}</button>`
  ).join("");
  view.innerHTML = `
    <section class="stats">
      <div class="stat"><b>${counts.all}</b><span>Captures</span></div>
      <div class="stat"><b>${counts.ready}</b><span>Ready</span></div>
      <div class="stat"><b>${counts.cracked}</b><span>Recovered</span></div>
      <div class="stat"><b>${counts.failed}</b><span>Failed</span></div>
    </section>
    <div class="toolbar">
      <div class="chips">${chips}</div>
      <input class="grow" id="q" placeholder="ESSID or BSSID" value="${esc(state.query)}">
      <input id="since" type="date" aria-label="From date" value="${esc(state.since)}">
      <input id="until" type="date" aria-label="To date" value="${esc(state.until)}">
    </div>
    <div id="vault-table"></div>`;
  document.getElementById("q").addEventListener("input", (event) => {
    state.query = event.target.value;
    state.offset.vault = 0;
    clearTimeout(state.searchTimer);
    state.searchTimer = setTimeout(refreshVaultTable, 250);
  });
  const onDate = () => {
    state.since = document.getElementById("since").value;
    state.until = document.getElementById("until").value;
    state.offset.vault = 0;
    refreshVaultTable();
  };
  document.getElementById("since").addEventListener("change", onDate);
  document.getElementById("until").addEventListener("change", onDate);
  paintCaptures();
}

async function refreshVaultTable() {
  if (state.view !== "vault") return;
  try {
    const data = await api("/api/captures?" + captureParams().toString());
    state.captures = data.captures;
    state.totals.vault = data.total;
    paintCaptures();
  } catch (err) {
    toast(err.message, true);
  }
}

function paintCaptures() {
  const rows = state.captures;
  const host = document.getElementById("vault-table");
  if (!host) return;
  if (!rows.length) {
    host.innerHTML = `<p class="empty">Nothing in this view yet. Drop a capture to start the vault.</p>`;
    return;
  }
  host.innerHTML = `<div class="table-wrap"><table>
    <thead><tr><th>ESSID</th><th>BSSID</th><th>Tag</th><th>Quality</th><th>Tried</th><th>Where</th></tr></thead>
    <tbody>${rows.map((row) => `<tr data-open="${row.id}">
      <td>${esc(row.essid || "(hidden)")}</td>
      <td class="mono">${esc(row.bssid || "—")}</td>
      <td><span class="tag ${esc(row.tag)}">${esc(label(row.tag))}</span></td>
      <td class="mono">${esc(row.quality || 0)}</td>
      <td class="mono">${esc(row.tried || 0)}</td>
      <td class="mono">${row.lat == null ? "—" : esc(Number(row.lat).toFixed(4) + ", " + Number(row.lon).toFixed(4))}</td>
    </tr>`).join("")}</tbody></table></div>${pager("vault", state.totals.vault, state.offset.vault || 0)}`;
}

function formatWhen(iso) {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString();
}

async function copyPassphrase(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch (_err) {
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    document.body.appendChild(area);
    area.select();
    document.execCommand("copy");
    area.remove();
  }
  toast("Passphrase copied");
}

async function renderCracked() {
  const params = new URLSearchParams({
    limit: String(PAGE),
    offset: String(state.offset.cracked || 0),
  });
  if (state.crackQuery.trim()) params.set("q", state.crackQuery.trim());
  if (state.crackSince) params.set("since", state.crackSince);
  if (state.crackUntil) params.set("until", state.crackUntil);
  const data = await api("/api/cracked?" + params.toString());
  state.cracked = data.entries;
  state.totals.cracked = data.count;
  const total = data.unfiltered ?? data.count;
  const filtered = Boolean(state.crackQuery.trim() || state.crackSince || state.crackUntil);
  const table = data.entries.length ? `<div class="table-wrap"><table>
      <thead><tr><th>ESSID</th><th>BSSID</th><th>Passphrase</th><th>Wordlist</th><th>When</th><th>Note</th></tr></thead>
      <tbody>${data.entries.map((row) => {
        const phrase = row.passphrase
          ? `<span class="mono">${esc(row.passphrase)}</span> <button type="button" data-copy="${row.capture_id}">Copy</button>`
          : `<span class="muted">Not stored</span>`;
        return `<tr>
          <td><button type="button" class="linkish" data-open="${row.capture_id}">${esc(row.essid || "(hidden)")}</button></td>
          <td class="mono">${esc(row.bssid || "—")}</td>
          <td>${phrase}</td>
          <td>${esc(row.wordlist || "—")}</td>
          <td class="mono">${esc(formatWhen(row.cracked_at))}</td>
          <td>
            <form class="note-row" data-crack-note="${row.capture_id}">
              <input name="notes" maxlength="280" placeholder="Short note" value="${esc(row.notes || "")}">
              <button type="submit">Save</button>
            </form>
          </td>
        </tr>`;
      }).join("")}</tbody>
    </table></div>${pager("cracked", data.count, state.offset.cracked || 0)}`
    : `<p class="empty">${filtered ? "No matches for that filter." : "No recovered handshakes yet. Paste a known password below, or wait for a job."}</p>`;
  view.innerHTML = `
    <div class="toolbar">
      <p class="count-line"><b>${total}</b> cracked</p>
      <input class="grow" id="crack-q" placeholder="ESSID, BSSID, or wordlist" value="${esc(state.crackQuery)}">
      <input id="crack-since" type="date" aria-label="From date" value="${esc(state.crackSince)}">
      <input id="crack-until" type="date" aria-label="To date" value="${esc(state.crackUntil)}">
      <a class="button" href="/api/export/cracked.csv">Export CSV</a>
    </div>
    <form id="mark-search" class="card toolbar">
      <input class="grow" name="q" placeholder="Find a handshake to mark cracked" required>
      <button type="submit" style="width:auto">Find</button>
    </form>
    <div id="mark-hits"></div>
    ${table}`;
  document.getElementById("crack-q").addEventListener("input", (event) => {
    state.crackQuery = event.target.value;
    state.offset.cracked = 0;
    clearTimeout(state.crackTimer);
    state.crackTimer = setTimeout(renderCracked, 250);
  });
  const onDate = () => {
    state.crackSince = document.getElementById("crack-since").value;
    state.crackUntil = document.getElementById("crack-until").value;
    state.offset.cracked = 0;
    renderCracked();
  };
  document.getElementById("crack-since").addEventListener("change", onDate);
  document.getElementById("crack-until").addEventListener("change", onDate);
}

function renderDrop() {
  const warn = !state.tools.hcxpcapngtool
    ? `<p class="note failed">hcxpcapngtool is not on PATH. Hash files (.hc22000) still import. PCAP conversion will be logged as failed.</p>`
    : "";
  view.innerHTML = `
    ${warn}
    <div class="dropzone" id="dropzone">
      <div><strong>Drop captures</strong>pcap, pcapng, cap, or hc22000. Click to browse.</div>
      <input id="file" type="file" multiple hidden accept=".pcap,.pcapng,.cap,.hc22000,.22000,.txt">
    </div>
    <div id="drop-log" class="stack"></div>`;
}

async function uploadFiles(fileList) {
  const form = new FormData();
  for (const file of fileList) form.append("files", file);
  const log = document.getElementById("drop-log");
  log.innerHTML = `<p class="empty">Working…</p>`;
  try {
    const data = await api("/api/drop", { method: "POST", body: form });
    const blocks = [];
    data.results.forEach((result) => {
      result.outcomes.forEach((item) => {
        blocks.push(`<p class="note ${esc(item.action)}"><strong>${esc(result.filename)}</strong> — ${esc(item.message)}</p>`);
      });
    });
    log.innerHTML = blocks.join("") || `<p class="empty">No outcomes.</p>`;
    toast(`Processed ${data.processed} file(s)`);
  } catch (err) {
    log.innerHTML = `<p class="note failed">${esc(err.message)}</p>`;
    toast(err.message, true);
  }
}

async function renderNotes() {
  const params = new URLSearchParams({
    limit: String(PAGE),
    offset: String(state.offset.notes || 0),
  });
  if (state.noteQuery.trim()) params.set("q", state.noteQuery.trim());
  if (state.noteKind) params.set("tag", state.noteKind);
  if (state.noteSince) params.set("since", state.noteSince);
  if (state.noteUntil) params.set("until", state.noteUntil);
  const [notes, insights] = await Promise.all([
    api("/api/notes?" + params.toString()),
    api("/api/insights"),
  ]);
  state.totals.notes = notes.total || notes.notes.length;
  const patterns = insights.essid_patterns.map((row) =>
    `<tr><td>${esc(row.pattern)}</td><td class="mono">${esc(row.count)}</td></tr>`
  ).join("");
  const board = insights.wordlist_board.map((row) => {
    const rate = row.rate == null ? "—" : `${Math.round(row.rate * 100)}%`;
    const avg = row.average_seconds == null ? "—" : `${Math.round(row.average_seconds)}s`;
    return `<tr><td>${esc(row.name)}</td><td class="mono">${esc(row.cracked)}</td><td class="mono">${esc(row.exhausted)}</td><td class="mono">${esc(rate)}</td><td class="mono">${esc(avg)}</td></tr>`;
  }).join("");
  const groups = insights.failed_groups.map((group) =>
    `<p class="note failed"><strong>${esc(group.wordlist)}</strong> exhausted together: ${esc(group.essids.join(", ") || "—")}</p>`
  ).join("");
  const feed = notes.notes.map((note) =>
    `<p class="note ${esc(note.kind)}">${esc(note.message)}<small>${esc(note.kind)} · ${esc(note.essid || "vault")} · ${esc(note.created_at)}</small></p>`
  ).join("");
  const kinds = ["", "import", "duplicate", "failed", "manual", "job", "map"];
  view.innerHTML = `
    <div class="toolbar">
      <input class="grow" id="note-q" placeholder="ESSID, BSSID, or note text" value="${esc(state.noteQuery)}">
      <select id="note-kind" aria-label="Note kind">
        ${kinds.map((kind) => `<option value="${kind}" ${state.noteKind === kind ? "selected" : ""}>${kind ? esc(kind) : "Any kind"}</option>`).join("")}
      </select>
      <input id="note-since" type="date" aria-label="From date" value="${esc(state.noteSince)}">
      <input id="note-until" type="date" aria-label="To date" value="${esc(state.noteUntil)}">
    </div>
    <div class="two">
      <section class="stack">
        <form id="note-form" class="card stack">
          <h2>Add a note</h2>
          <textarea name="message" placeholder="What you want to remember" required></textarea>
          <select name="capture_id"><option value="">Vault-wide</option>
            ${state.captures.map((row) => `<option value="${row.id}">${esc(row.essid || row.filename)}</option>`).join("")}
          </select>
          <button class="primary" type="submit">Save note</button>
        </form>
        <div class="stack">${feed || `<p class="empty">No notes yet.</p>`}${pager("notes", state.totals.notes, state.offset.notes || 0)}</div>
      </section>
      <section class="stack">
        <div class="card">
          <h2>ESSID patterns</h2>
          <table><tbody>${patterns || `<tr><td>No networks yet</td></tr>`}</tbody></table>
        </div>
        <div class="card">
          <h2>Wordlist board</h2>
          <table><thead><tr><th>List</th><th>Hit</th><th>Miss</th><th>Rate</th><th>Avg</th></tr></thead>
          <tbody>${board || `<tr><td colspan="5">No attempts yet</td></tr>`}</tbody></table>
        </div>
        ${groups}
      </section>
    </div>`;
  if (!state.captures.length) {
    const caps = await api("/api/captures");
    state.captures = caps.captures;
    const select = view.querySelector("select[name=capture_id]");
    if (select) {
      select.innerHTML = `<option value="">Vault-wide</option>` + state.captures.map((row) =>
        `<option value="${row.id}">${esc(row.essid || row.filename)}</option>`).join("");
    }
  }
  document.getElementById("note-q").addEventListener("input", (event) => {
    state.noteQuery = event.target.value;
    state.offset.notes = 0;
    clearTimeout(state.noteTimer);
    state.noteTimer = setTimeout(renderNotes, 250);
  });
  const reloadNotes = () => {
    state.noteKind = document.getElementById("note-kind").value;
    state.noteSince = document.getElementById("note-since").value;
    state.noteUntil = document.getElementById("note-until").value;
    state.offset.notes = 0;
    renderNotes();
  };
  document.getElementById("note-kind").addEventListener("change", reloadNotes);
  document.getElementById("note-since").addEventListener("change", reloadNotes);
  document.getElementById("note-until").addEventListener("change", reloadNotes);
}

function renderWordlists() {
  view.innerHTML = `
    <div class="two">
      <form id="wl-upload" class="card stack">
        <h2>Upload a wordlist</h2>
        <input type="file" name="file" required>
        <button class="primary" type="submit">Add file</button>
      </form>
      <form id="wl-path" class="card stack">
        <h2>Use a path on this machine</h2>
        <input name="path" placeholder="/path/to/wordlist.txt" required>
        <input name="name" placeholder="Name (optional)">
        <button class="primary" type="submit">Register path</button>
      </form>
    </div>
    <div id="wl-table"></div>`;
  paintWordlists();
}

async function paintWordlists() {
  const data = await api("/api/wordlists");
  state.wordlists = data.wordlists;
  const host = document.getElementById("wl-table");
  if (!host) return;
  if (!state.wordlists.length) {
    host.innerHTML = `<p class="empty">No wordlists yet. Nothing is bundled.</p>`;
    return;
  }
  host.innerHTML = `<div class="table-wrap"><table>
    <thead><tr><th>Name</th><th>Lines</th><th>Attempts</th><th>Hits</th><th></th></tr></thead>
    <tbody>${state.wordlists.map((row) => `<tr>
      <td>${esc(row.name)}<div class="mono">${esc(row.path)}</div></td>
      <td class="mono">${row.line_count == null ? "…" : esc(row.line_count)}</td>
      <td class="mono">${esc(row.attempts || 0)}</td>
      <td class="mono">${esc(row.cracked || 0)}</td>
      <td><button type="button" data-del-wl="${row.id}">Remove</button></td>
    </tr>`).join("")}</tbody></table></div>`;
}

async function renderJobs() {
  if (!state.wordlists.length) state.wordlists = (await api("/api/wordlists")).wordlists;
  const choices = await api("/api/captures?hash_only=1&limit=50");
  const ready = choices.captures.filter((row) => row.has_hash);
  view.innerHTML = `
    <p class="note">Runs hashcat in dictionary mode on a hash already in the vault. Pause writes a session file so Resume works after the app closes. Only test networks you are allowed to test.</p>
    ${state.tools.hashcat ? "" : `<p class="note failed">hashcat is not on PATH. Jobs will be recorded and marked failed until you install it.</p>`}
    <form id="job-form" class="card toolbar">
      <select name="capture_id" required>${ready.map((row) => `<option value="${row.id}">${esc(row.essid || "(hidden)")} · ${esc(row.bssid || "")}</option>`).join("") || `<option value="">No hashes yet</option>`}</select>
      <select name="wordlist_id" required>${state.wordlists.map((row) => `<option value="${row.id}">${esc(row.name)}</option>`).join("") || `<option value="">No wordlists</option>`}</select>
      <button class="primary" type="submit" style="width:auto" ${ready.length && state.wordlists.length ? "" : "disabled"}>Start</button>
    </form>
    <div id="job-confirm"></div>
    <div id="job-table"></div>`;
  await paintJobs();
  startPoll();
}

async function paintJobs() {
  const data = await api(`/api/jobs?limit=${PAGE}&offset=${state.offset.jobs || 0}`);
  state.jobs = data.jobs;
  state.totals.jobs = data.total || data.jobs.length;
  const live = state.jobs.some((job) => ["queued", "running", "pausing"].includes(job.status));
  document.getElementById("live-dot").hidden = !live;
  const host = document.getElementById("job-table");
  if (!host) return;
  if (!state.jobs.length) {
    host.innerHTML = `<p class="empty">No jobs yet.</p>`;
    return;
  }
  host.innerHTML = `<div class="table-wrap"><table>
    <thead><tr><th>Network</th><th>Wordlist</th><th>Status</th><th>Progress</th><th></th></tr></thead>
    <tbody>${state.jobs.map((job) => {
      const actions = [];
      if (job.status === "running" || job.status === "queued") {
        actions.push(`<button type="button" data-job="pause" data-id="${job.id}">Pause</button>`);
        actions.push(`<button type="button" data-job="stop" data-id="${job.id}">Stop</button>`);
      }
      if (["paused", "interrupted", "aborted"].includes(job.status)) {
        actions.push(`<button type="button" data-job="resume" data-id="${job.id}">Resume</button>`);
      }
      const extra = job.has_secret ? `<div class="mono">see Cracked</div>` : (job.error ? `<div class="mono">${esc(job.error.split("\n")[0])}</div>` : "");
      return `<tr>
        <td>${esc(job.essid || "(hidden)")}<div class="mono">${esc(job.bssid || "")}</div></td>
        <td>${esc(job.wordlist)}</td>
        <td><span class="tag ${esc(job.status)}">${esc(label(job.status))}</span>${extra}</td>
        <td><div class="bar"><span style="width:${Math.max(0, Math.min(100, Number(job.progress) || 0))}%"></span></div>
          <div class="mono">${esc(job.speed || "")} ${esc(job.eta || "")}</div></td>
        <td class="toolbar">${actions.join("")}</td>
      </tr>`;
    }).join("")}</tbody></table></div>${pager("jobs", state.totals.jobs, state.offset.jobs || 0)}`;
}

function startPoll() {
  stopPoll();
  state.poll = setInterval(async () => {
    if (state.view !== "jobs") return;
    try { await paintJobs(); } catch (_err) { /* locked or transient */ }
  }, 2000);
}

function stopPoll() {
  if (state.poll) clearInterval(state.poll);
  state.poll = null;
}

async function renderMap() {
  view.innerHTML = `
    <form id="csv-form" class="toolbar">
      <input type="file" name="file" accept=".csv,text/csv" required>
      <button class="primary" type="submit" style="width:auto">Import CSV</button>
      <button type="button" id="clear-map">Clear imported points</button>
    </form>
    <div class="legend"><span><i class="swatch cap"></i>Vault</span><span><i class="swatch ward"></i>Wardrive</span></div>
    <div id="map"></div>
    <p class="fine">WiGLE exports and simple bssid, essid, lat, lon files. Tiles come from OpenStreetMap.</p>`;
  await paintMap();
}

async function paintMap() {
  const data = await api("/api/map");
  const el = document.getElementById("map");
  if (!el || typeof L === "undefined") {
    if (el) el.innerHTML = `<p class="empty">Map library failed to load.</p>`;
    return;
  }
  if (state.map) state.map.remove();
  const map = L.map(el, { zoomControl: true });
  state.map = map;
  L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
    attribution: "&copy; OpenStreetMap",
    maxZoom: 19,
  }).addTo(map);
  const group = [];
  data.points.forEach((point) => {
    const marker = L.circleMarker([point.lat, point.lon], {
      radius: 5, color: "#8e99a6", weight: 1, fillOpacity: 0.85,
    });
    marker.bindPopup(`<strong>${esc(point.essid || "(hidden)")}</strong><br>${esc(point.bssid || "")}`);
    marker.addTo(map);
    group.push(marker);
  });
  data.captures.forEach((capture) => {
    const marker = L.circleMarker([capture.lat, capture.lon], {
      radius: 8, color: "#e0a24a", weight: 2, fillColor: "#e0a24a", fillOpacity: 0.95,
    });
    marker.bindPopup(`<strong>${esc(capture.essid || "(hidden)")}</strong><br>${esc(capture.bssid || "")}`);
    marker.on("click", () => openCapture(capture.id));
    marker.addTo(map);
    group.push(marker);
  });
  if (group.length) map.fitBounds(L.featureGroup(group).getBounds().pad(0.25));
  else map.setView([20, 0], 2);
  setTimeout(() => map.invalidateSize(), 60);
}

async function renderPlugins() {
  const data = await api("/api/plugins");
  view.innerHTML = `
    <div class="toolbar">
      <button class="primary" type="button" id="run-plugins" style="width:auto">Run on ready captures</button>
    </div>
    <div class="stack">${data.plugins.map((plugin) => `
      <article class="card">
        <h2>${esc(plugin.name)}</h2>
        <p>${esc(plugin.summary || plugin.error || "")}</p>
        <p class="fine">${plugin.ok ? esc(plugin.file) : "Could not load: " + esc(plugin.error)}</p>
      </article>`).join("") || `<p class="empty">No plugins in the plugins folder.</p>`}
    </div>
    <div id="plugin-out" class="stack"></div>`;
}

async function openCapture(id) {
  const data = await api(`/api/captures/${id}`);
  const capture = data.capture;
  drawer.hidden = false;
  drawer.innerHTML = `
    <header>
      <div>
        <p class="kicker">${esc(capture.bssid || "no bssid")}</p>
        <h2>${esc(capture.essid || "(hidden)")}</h2>
      </div>
      <button type="button" id="close-drawer">Close</button>
    </header>
    <p><span class="tag ${esc(capture.tag)}">${esc(label(capture.tag))}</span>
      <span class="mono"> quality ${esc(capture.quality)} · ${esc(capture.hash_type || "n/a")}</span></p>
    <form id="cap-form" class="stack" style="margin-top:12px">
      <label>Tag
        <select name="tag">
          ${(capture.tag === "cracked" ? ["cracked"] : ["ready", "priority", "cracked", "ignore", "failed"]).map((tag) =>
            `<option value="${tag}" ${capture.tag === tag ? "selected" : ""}>${esc(label(tag))}</option>`).join("")}
        </select>
      </label>
      <label>Note
        <textarea name="notes">${esc(capture.notes || "")}</textarea>
      </label>
      <div class="toolbar">
        <input name="lat" placeholder="Latitude" value="${capture.lat ?? ""}">
        <input name="lon" placeholder="Longitude" value="${capture.lon ?? ""}">
      </div>
      <div class="toolbar">
        <button class="primary" type="submit" style="width:auto">Save</button>
        <button type="button" data-plugins="${capture.id}">Run plugins</button>
        <button type="button" class="danger" data-del-cap="${capture.id}">Delete</button>
      </div>
    </form>
    <form id="mark-form" class="stack" style="margin-top:12px">
      <label>Known password
        <input name="password" type="text" autocomplete="off" placeholder="Paste a passphrase you already know" ${capture.has_secret ? "disabled" : ""}>
      </label>
      <button type="submit" ${capture.has_secret ? "disabled" : ""}>${capture.has_secret ? "Passphrase already stored" : "Mark cracked"}</button>
      <p class="fine">Does not run hashcat. A stored passphrase is never replaced.</p>
    </form>
    <h2 style="margin-top:16px">Wordlists tried</h2>
    ${data.attempts.length ? data.attempts.map((row) =>
      `<p class="note">${esc(row.wordlist)} <span class="tag ${esc(row.status)}">${esc(label(row.status))}</span></p>`).join("")
      : `<p class="empty">None yet.</p>`}
    <h2 style="margin-top:16px">Hash</h2>
    <p class="mono" style="word-break:break-all">${capture.hash_line ? esc(capture.hash_line) : "No hash stored."}</p>
    <h2 style="margin-top:16px">Log</h2>
    ${data.events.map((row) => `<p class="note ${esc(row.kind)}">${esc(row.message)}<small>${esc(row.created_at)}</small></p>`).join("") || `<p class="empty">No log entries.</p>`}
  `;
}

document.getElementById("nav").addEventListener("click", (event) => {
  const button = event.target.closest("[data-view]");
  if (button) go(button.dataset.view);
});

document.getElementById("lock-btn").addEventListener("click", async () => {
  try {
    const status = await api("/api/vault/lock", { method: "POST", body: {} });
    showLock(status.exists);
    toast("Vault locked");
  } catch (err) {
    toast(err.message, true);
  }
});

document.getElementById("lock-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const password = document.getElementById("password").value;
  const creating = !document.getElementById("create-row").hidden;
  if (creating && !document.getElementById("create").checked) {
    toast("Confirm that you want to create a new vault.", true);
    return;
  }
  try {
    await api("/api/vault/unlock", { method: "POST", body: { password, create: creating } });
    document.getElementById("password").value = "";
    state.tools = (await api("/api/tools"));
    showApp();
    toolPill();
    go("vault");
  } catch (err) {
    toast(err.message, true);
  }
});

view.addEventListener("click", async (event) => {
  const filter = event.target.closest("[data-filter]");
  if (filter) {
    state.filter = filter.dataset.filter;
    state.offset.vault = 0;
    renderVault();
    return;
  }
  const pageBtn = event.target.closest("[data-page]");
  if (pageBtn && !pageBtn.disabled) {
    const name = pageBtn.dataset.page;
    state.offset[name] = Math.max(0, (state.offset[name] || 0) + Number(pageBtn.dataset.dir) * PAGE);
    renderers[name]();
    return;
  }
  const open = event.target.closest("[data-open]");
  if (open) { openCapture(open.dataset.open); return; }
  const copy = event.target.closest("[data-copy]");
  if (copy) {
    const entry = state.cracked.find((row) => String(row.capture_id) === copy.dataset.copy);
    if (entry && entry.passphrase) copyPassphrase(entry.passphrase);
    return;
  }
  if (event.target.id === "dropzone" || event.target.closest("#dropzone")) {
    if (event.target.id !== "file") document.getElementById("file")?.click();
  }
  const delWl = event.target.closest("[data-del-wl]");
  if (delWl) {
    try {
      await api(`/api/wordlists/${delWl.dataset.delWl}`, { method: "DELETE" });
      toast("Wordlist removed");
      paintWordlists();
    } catch (err) { toast(err.message, true); }
  }
  const jobBtn = event.target.closest("[data-job]");
  if (jobBtn) {
    try {
      await api(`/api/jobs/${jobBtn.dataset.id}/${jobBtn.dataset.job}`, { method: "POST", body: {} });
      await paintJobs();
    } catch (err) { toast(err.message, true); }
  }
  if (event.target.id === "clear-map") {
    try {
      await api("/api/map/points", { method: "DELETE" });
      toast("Imported points cleared");
      paintMap();
    } catch (err) { toast(err.message, true); }
  }
  if (event.target.id === "run-plugins") {
    const out = document.getElementById("plugin-out");
    out.innerHTML = `<p class="empty">Running…</p>`;
    try {
      const data = await api("/api/plugins/run", { method: "POST", body: {} });
      out.innerHTML = data.results.map((row) =>
        `<p class="note ${row.ok ? "plugin" : "failed"}"><strong>${esc(row.plugin)}</strong> ${esc(row.essid || "")} — ${esc(row.ok ? (row.result.note || JSON.stringify(row.result)) : row.error)}</p>`
      ).join("") || `<p class="empty">Nothing to run.</p>`;
    } catch (err) {
      out.innerHTML = `<p class="note failed">${esc(err.message)}</p>`;
    }
  }
});

view.addEventListener("change", (event) => {
  if (event.target.id === "file") uploadFiles(event.target.files);
});

view.addEventListener("dragover", (event) => {
  if (!event.target.closest("#dropzone")) return;
  event.preventDefault();
  document.getElementById("dropzone").classList.add("dragover");
});
view.addEventListener("dragleave", (event) => {
  if (event.target.closest("#dropzone")) document.getElementById("dropzone").classList.remove("dragover");
});
view.addEventListener("drop", (event) => {
  const zone = event.target.closest("#dropzone");
  if (!zone) return;
  event.preventDefault();
  zone.classList.remove("dragover");
  uploadFiles(event.dataTransfer.files);
});

view.addEventListener("submit", async (event) => {
  const form = event.target;
  if (form.dataset.mark) {
    event.preventDefault();
    try {
      const result = await api(`/api/captures/${form.dataset.mark}/mark-cracked`, {
        method: "POST",
        body: { password: form.password.value },
      });
      toast(result.kept_existing ? "Already stored. Kept the original." : "Marked cracked");
      renderCracked();
    } catch (err) { toast(err.message, true); }
    return;
  }
  if (form.id === "mark-search") {
    event.preventDefault();
    try {
      const data = await api("/api/captures?limit=8&q=" + encodeURIComponent(form.q.value));
      const host = document.getElementById("mark-hits");
      if (!host) return;
      host.innerHTML = data.captures.length ? data.captures.map((row) => `
        <form class="card toolbar" data-mark="${row.id}">
          <div>${esc(row.essid || "(hidden)")} <span class="mono">${esc(row.bssid || "—")}</span></div>
          <input class="grow" name="password" type="text" autocomplete="off" placeholder="Known password" ${row.has_secret ? "disabled" : "required"}>
          <button type="submit" style="width:auto" ${row.has_secret ? "disabled" : ""}>${row.has_secret ? "Already stored" : "Mark cracked"}</button>
        </form>`).join("") : `<p class="empty">No handshake matched.</p>`;
    } catch (err) { toast(err.message, true); }
    return;
  }
  if (form.dataset.crackNote) {
    event.preventDefault();
    try {
      await api(`/api/cracked/${form.dataset.crackNote}`, { method: "PATCH", body: { notes: form.notes.value } });
      const entry = state.cracked.find((row) => String(row.capture_id) === form.dataset.crackNote);
      if (entry) entry.notes = form.notes.value;
      toast("Note saved");
    } catch (err) { toast(err.message, true); }
    return;
  }
  if (form.id === "note-form") {
    event.preventDefault();
    const body = { message: form.message.value, capture_id: form.capture_id.value || null };
    try {
      await api("/api/notes", { method: "POST", body });
      toast("Note saved");
      renderNotes();
    } catch (err) { toast(err.message, true); }
  }
  if (form.id === "wl-upload") {
    event.preventDefault();
    const data = new FormData(form);
    try {
      await api("/api/wordlists/upload", { method: "POST", body: data });
      form.reset();
      toast("Wordlist added");
      paintWordlists();
    } catch (err) { toast(err.message, true); }
  }
  if (form.id === "wl-path") {
    event.preventDefault();
    try {
      await api("/api/wordlists/path", { method: "POST", body: { path: form.path.value, name: form.name.value } });
      form.reset();
      toast("Path registered");
      paintWordlists();
    } catch (err) { toast(err.message, true); }
  }
  if (form.id === "job-form") {
    event.preventDefault();
    await sendJob(false);
  }
  if (form.id === "csv-form") {
    event.preventDefault();
    const data = new FormData(form);
    try {
      const result = await api("/api/map/import", { method: "POST", body: data });
      toast(`Imported ${result.imported} points, linked ${result.linked}`);
      paintMap();
    } catch (err) { toast(err.message, true); }
  }
});

async function sendJob(confirm) {
  const form = document.getElementById("job-form");
  if (!form) return;
  const body = {
    capture_id: Number(form.capture_id.value),
    wordlist_id: Number(form.wordlist_id.value),
    confirm,
  };
  try {
    await api("/api/jobs", { method: "POST", body });
    const box = document.getElementById("job-confirm");
    if (box) box.innerHTML = "";
    toast("Job queued");
    paintJobs();
  } catch (err) {
    if (err.status === 409 && /already tried/i.test(err.message)) {
      const box = document.getElementById("job-confirm");
      box.innerHTML = `<p class="note">${esc(err.message)} <button type="button" id="confirm-job">Run again</button></p>`;
      document.getElementById("confirm-job").onclick = () => sendJob(true);
      return;
    }
    toast(err.message, true);
  }
}

drawer.addEventListener("click", async (event) => {
  if (event.target.id === "close-drawer") drawer.hidden = true;
  const plugin = event.target.closest("[data-plugins]");
  if (plugin) {
    try {
      const data = await api("/api/plugins/run", { method: "POST", body: { capture_id: Number(plugin.dataset.plugins) } });
      toast(data.results.map((row) => `${row.plugin}: ${row.ok ? (row.result.note || "ok") : row.error}`).join(" · ") || "No plugins");
      openCapture(plugin.dataset.plugins);
    } catch (err) { toast(err.message, true); }
  }
  const del = event.target.closest("[data-del-cap]");
  if (del) {
    try {
      await api(`/api/captures/${del.dataset.delCap}`, { method: "DELETE" });
      drawer.hidden = true;
      toast("Capture removed");
      if (state.view === "vault") renderVault();
    } catch (err) { toast(err.message, true); }
  }
});

drawer.addEventListener("submit", async (event) => {
  const form = event.target;
  if (form.id === "mark-form") {
    event.preventDefault();
    const id = drawer.querySelector("[data-del-cap]").dataset.delCap;
    try {
      const result = await api(`/api/captures/${id}/mark-cracked`, {
        method: "POST",
        body: { password: form.password.value },
      });
      toast(result.kept_existing ? "Already stored. Kept the original." : "Marked cracked");
      openCapture(id);
      if (state.view === "vault" || state.view === "cracked") renderers[state.view]();
    } catch (err) { toast(err.message, true); }
    return;
  }
  if (form.id !== "cap-form") return;
  event.preventDefault();
  const id = drawer.querySelector("[data-del-cap]").dataset.delCap;
  const body = { tag: form.tag.value, notes: form.notes.value };
  if (form.lat.value || form.lon.value) {
    body.lat = form.lat.value;
    body.lon = form.lon.value;
  }
  try {
    await api(`/api/captures/${id}`, { method: "PATCH", body });
    toast("Saved");
    openCapture(id);
    if (state.view === "vault") renderVault();
  } catch (err) { toast(err.message, true); }
});

async function boot() {
  try {
    const status = await api("/api/vault/status");
    if (!status.locked) {
      state.tools = await api("/api/tools");
      showApp();
      toolPill();
      go("vault");
      return;
    }
    showLock(status.exists);
  } catch (err) {
    showLock(false);
    toast(err.message, true);
  }
}

boot();
