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
function cell(tr, text, tag = "td") {
  const el = document.createElement(tag);
  el.textContent = text; // textContent only: log data is never treated as HTML
  tr.appendChild(el);
  return el;
}
function run() {
  const r = analyze($("log").value);
  $("summary").textContent = `${r.parsed} lines analysed, ${r.skipped} skipped, ${r.uniqueIps} IP addresses, ${r.findings.length} findings`;
  const body = $("rows");
  body.replaceChildren();
  for (const f of r.findings) {
    const tr = body.insertRow();
    cell(tr, f.severity).className = f.severity;
    cell(tr, f.type); cell(tr, f.ip); cell(tr, f.count); cell(tr, f.evidence).className = "evidence";
  }
  $("results").hidden = false;
}
$("load").onclick = () => { $("log").value = sample(); run(); };
$("run").onclick = run;
$("file").onchange = async (e) => {
  const f = e.target.files[0];
  if (!f) return;
  if (f.size > 5 * 1024 * 1024) { alert("Choose a file under 5 MB."); return; }
  $("log").value = await f.text();
  run();
};
