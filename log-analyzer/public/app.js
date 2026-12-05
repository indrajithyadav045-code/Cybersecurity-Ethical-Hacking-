const $ = (id) => document.getElementById(id);
// Fictional sample using documentation-only IP ranges
function sample() {
  const row = (ip, s, req, code, ua = "Mozilla/5.0") =>
    `${ip} - - [05/Dec/2026:10:00:${String(s).padStart(2, "0")} +0530] "${req} HTTP/1.1" ${code} 512 "-" "${ua}"`;
  const out = [row("192.0.2.10", 1, "GET /index.html", 200),
    row("198.51.100.7", 2, "GET /item?id=1%20UNION%20SELECT%20password", 500),
    row("198.51.100.7", 3, "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E", 200),
    row("203.0.113.5", 4, "GET /download?f=../../etc/passwd", 403),
    row("203.0.113.5", 5, "GET /.env", 404, "Nikto/2.5")];
  for (let i = 10; i < 16; i++) out.push(row("203.0.113.99", i, "POST /login", 401));
  return out.join("\n");
}
const ADVICE = {
  "SQL injection attempt": "Use parameterised queries and check what the server returned.",
  "Cross-site scripting attempt": "Escape output and set a Content-Security-Policy.",
  "Path traversal attempt": "Validate file paths against an allowed list.",
  "Sensitive file probe": "Check that secret files are not publicly served.",
  "Scanner user agent": "Review this IP's other requests and consider rate limiting.",
  "Possible brute force": "Add rate limiting and multi-factor authentication.",
  "Possible directory scanning": "Review the requested paths and consider rate limiting.",
};
let findings = [], filter = "All";
function el(parent, tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text; // textContent only: log data is never treated as HTML
  if (cls) node.className = cls;
  parent.appendChild(node);
  return node;
}
function render() {
  const list = $("list");
  list.replaceChildren();
  const shown = findings.filter((f) => filter === "All" || f.severity === filter);
  if (!shown.length) el(list, "p", findings.length ? "No findings at this severity." : "No known attack patterns found. This does not prove the system is safe.", "muted");
  for (const f of shown) {
    const card = el(list, "article", undefined, "finding " + f.severity);
    el(card, "span", f.severity.toUpperCase(), "sev");
    el(card, "h3", `${f.type} · ${f.ip}`);
    el(card, "p", "What to do: " + ADVICE[f.type]);
    const d = el(card, "details");
    el(d, "summary", f.count > 1 ? `Evidence (first of ${f.count} matching lines)` : "Evidence");
    el(d, "pre", f.evidence);
  }
}
function run() {
  const r = analyze($("log").value);
  findings = r.findings;
  $("results").hidden = !r.parsed;
  $("status").textContent = r.parsed
    ? `Analysis complete: ${findings.length} findings, ${r.skipped} lines skipped.`
    : "No readable log lines found. Use Apache or Nginx common or combined format.";
  const stats = $("stats");
  stats.replaceChildren();
  const count = (s) => findings.filter((f) => f.severity === s).length;
  for (const [n, label, cls] of [[count("High"), "High findings", "High"], [count("Medium"), "Medium findings", "Medium"], [r.uniqueIps, "Source IPs", ""], [r.parsed, "Lines analysed", ""]]) {
    const s = el(stats, "div", undefined, "stat " + cls);
    el(s, "b", n); el(s, "span", label);
  }
  render();
}
// Quote every cell and neutralise spreadsheet formulas
const csvCell = (v) => '"' + String(v).replace(/^([=+\-@\t\r])/, "'$1").replace(/"/g, '""') + '"';
$("export").onclick = () => {
  const rows = [["severity", "finding", "ip", "count", "evidence"], ...findings.map((f) => [f.severity, f.type, f.ip, f.count, f.evidence])];
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([rows.map((r) => r.map(csvCell).join(",")).join("\n")], { type: "text/csv" }));
  a.download = "findings.csv";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};
for (const b of document.querySelectorAll("[data-f]")) b.onclick = () => {
  filter = b.dataset.f;
  document.querySelectorAll("[data-f]").forEach((x) => x.setAttribute("aria-pressed", x === b));
  render();
};
async function openFile(f) {
  if (!f) return;
  if (f.size > 5 * 1024 * 1024) { $("status").textContent = "Choose a file under 5 MB."; return; }
  $("log").value = await f.text();
  run();
}
$("load").onclick = () => { $("log").value = sample(); run(); };
$("run").onclick = run;
$("file").onchange = (e) => { openFile(e.target.files[0]); e.target.value = ""; };
const drop = $("drop");
window.addEventListener("dragover", (e) => e.preventDefault());
window.addEventListener("drop", (e) => e.preventDefault());
drop.ondragover = () => drop.classList.add("over");
drop.ondragleave = () => drop.classList.remove("over");
drop.ondrop = (e) => { drop.classList.remove("over"); openFile(e.dataTransfer.files[0]); };
