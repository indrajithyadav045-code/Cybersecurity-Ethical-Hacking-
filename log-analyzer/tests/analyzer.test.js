const test = require("node:test"), assert = require("node:assert");
const { analyze } = require("../public/analyzer.js");
const row = (req, code = 200, s = 0, ua = "Mozilla") =>
  `192.0.2.1 - - [05/Dec/2026:10:00:${String(s).padStart(2, "0")} +0530] "${req} HTTP/1.1" ${code} 10 "-" "${ua}"`;
const types = (t) => analyze(t).findings.map((f) => f.type);
const many = (n, req, code, step = 1) => Array.from({ length: n }, (_, i) => row(req, code, i * step)).join("\n");

test("normal traffic has no findings", () => assert.deepEqual(types(row("GET /index.html")), []));
test("SQL injection", () => assert.deepEqual(types(row("GET /a?id=1+UNION+SELECT+1")), ["SQL injection attempt"]));
test("XSS", () => assert.deepEqual(types(row("GET /s?q=%3Cscript%3E")), ["Cross-site scripting attempt"]));
test("path traversal", () => assert.deepEqual(types(row("GET /f?p=..%2F..%2Fx")), ["Path traversal attempt"]));
test("sensitive file", () => assert.deepEqual(types(row("GET /.env")), ["Sensitive file probe"]));
test("scanner agent", () => assert.deepEqual(types(row("GET /", 200, 0, "sqlmap/1.8")), ["Scanner user agent"]));
test("5 failed logins", () => assert.deepEqual(types(many(5, "POST /login", 401)), ["Possible brute force"]));
test("4 failed logins ignored", () => assert.deepEqual(types(many(4, "POST /login", 401)), []));
test("failures spread over more than 60s ignored", () => assert.deepEqual(types([0,1,2,3].map((s) => row("POST /login", 401, s)).concat(row("POST /login", 401, 0).replace("10:00:00","10:05:00")).join("\n")), []));
test("10 not-found responses", () => assert.deepEqual(types(many(10, "GET /x", 404)), ["Possible directory scanning"]));
test("bad lines are counted", () => assert.equal(analyze("garbage\n" + row("GET /")).skipped, 1));
