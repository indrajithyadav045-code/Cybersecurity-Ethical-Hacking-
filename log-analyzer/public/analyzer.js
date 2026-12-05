// Detection engine. Runs in the browser and in Node (for tests). Nothing is sent anywhere.
(function (root) {
  const LINE = /^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?/;
  const SIGNATURES = [
    ["SQL injection attempt", "High", /union[\s/*]+(all[\s/*]+)?select|'\s*or\s+'?\d+'?\s*=\s*'?\d|'\s*--|sleep\(\d+\)/i],
    ["Cross-site scripting attempt", "High", /<script|javascript:|on(error|load)\s*=/i],
    ["Path traversal attempt", "High", /\.\.[\/\\]|\/etc\/passwd/i],
    ["Sensitive file probe", "Medium", /\/(\.env|\.git\/|wp-config|phpmyadmin)/i],
  ];
  const SCANNERS = /sqlmap|nikto|nmap|gobuster|dirbuster/i;

  function decode(s) {
    s = s.replace(/\+/g, " ");
    try { return decodeURIComponent(s); } catch (e) { return s; }
  }
  function time(s) {
    const m = s.match(/^(\d+)\/(\w+)\/(\d+):(\d+:\d+:\d+) ([+-]\d{4})/);
    return m ? Date.parse(`${m[1]} ${m[2]} ${m[3]} ${m[4]} ${m[5]}`) : NaN;
  }
  // True if `limit` events fall inside any window of `ms`
  function burst(times, limit, ms) {
    times.sort((a, b) => a - b);
    return times.some((t, i) => i + limit - 1 < times.length && times[i + limit - 1] - t <= ms);
  }

  function analyze(text) {
    const found = new Map(), fails = {}, missing = {}, ips = new Set();
    let parsed = 0, skipped = 0;
    function add(ip, type, severity, evidence) {
      const key = ip + "|" + type;
      if (found.has(key)) found.get(key).count++;
      else found.set(key, { ip, type, severity, count: 1, evidence: evidence.slice(0, 200) });
    }
    for (const line of text.split(/\r?\n/)) {
      if (!line.trim()) continue;
      const m = line.length <= 4000 && line.match(LINE);
      if (!m) { skipped++; continue; }
      const [, ip, when, method, path, status, agent] = m;
      parsed++; ips.add(ip);
      const target = decode(path);
      for (const [type, severity, re] of SIGNATURES) if (re.test(target)) add(ip, type, severity, line);
      if (agent && SCANNERS.test(agent)) add(ip, "Scanner user agent", "Medium", line);
      if (method === "POST" && /login|signin/i.test(path) && (status === "401" || status === "403"))
        (fails[ip] = fails[ip] || []).push(time(when));
      if (status === "404") (missing[ip] = missing[ip] || []).push(time(when));
    }
    for (const ip in fails) if (burst(fails[ip], 5, 60000))
      add(ip, "Possible brute force", "High", `${fails[ip].length} failed logins (5+ within 60s)`);
    for (const ip in missing) if (burst(missing[ip], 10, 60000))
      add(ip, "Possible directory scanning", "Medium", `${missing[ip].length} 404 responses (10+ within 60s)`);
    const rank = { High: 0, Medium: 1 };
    const findings = [...found.values()].sort((a, b) => rank[a.severity] - rank[b.severity] || b.count - a.count);
    return { parsed, skipped, uniqueIps: ips.size, findings };
  }
  if (typeof module !== "undefined") module.exports = { analyze };
  else root.analyze = analyze;
})(this);
