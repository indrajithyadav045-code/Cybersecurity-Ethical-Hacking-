# Secure Web Application Lab

A small practice app with a deliberately vulnerable mode and a fixed mode.
**Run it on your own machine only. Never deploy the vulnerable mode.** It listens on 127.0.0.1.

The app and report were prepared with AI assistance (Claude). The results in `docs/test-output.txt` come from a run in an AI sandbox; rerun them yourself before submitting.

## Run
    python3 test_lab.py              # test both versions
    python3 app.py vulnerable 8000   # or: fixed

Demo accounts (made up): alice / alice-demo-pass, bob / bob-demo-pass

## How the web application works
The client sends an HTTP request (method, path, headers, body); the server returns a status, headers and body. HTTP is stateless, so after login the server sets a session cookie that the browser sends with later requests. **Authentication** establishes who the user is; **authorisation** decides what that user may access.

## OWASP Top 10:2025 analysis
| Category | In this lab |
|---|---|
| A01 Broken Access Control | Tested: reading another user's note |
| A02 Security Misconfiguration | Partly: security headers added in fixed mode |
| A03 Software Supply Chain Failures | Not tested; the app uses only the Python standard library |
| A04 Cryptographic Failures | Code review: unsalted MD5 password hashes |
| A05 Injection | Tested: SQL injection and XSS |
| A06 Insecure Design | Not assessed |
| A07 Authentication Failures | Tested: forgeable session cookie |
| A08 Software or Data Integrity Failures | Not tested |
| A09 Security Logging and Alerting Failures | Gap in both modes: no logging |
| A10 Mishandling of Exceptional Conditions | Not tested |

## Vulnerability report
Severity is a judgement for this lab, not a CVSS score.

| ID | Finding | Severity | Test | Vulnerable result | Fixed result |
|---|---|---|---|---|---|
| V1 | SQL injection in login | Critical | name `alice' --`, wrong password | 200, logged in | 401 |
| V2 | Insecure direct object reference | High | alice requests `/note?id=2` | 200, bob's note | 404 |
| V3 | Forgeable session cookie | Critical | send `sid=2` without logging in | 200, bob's note | 401 |
| V4 | Reflected XSS | High | script tag in `/search?q=` | returned unescaped | returned escaped |
| V5 | Weak password storage | High | code review | unsalted MD5 | salted scrypt |

The XSS test checks the server response; confirm script execution in a browser during your demo.

## Remediation recommendations
| ID | Applied fix |
|---|---|
| V1 | Parameterised query |
| V2 | Check note ownership on the server |
| V3 | Random server-side session ID, HttpOnly and SameSite cookie |
| V4 | Escape output; add Content-Security-Policy |
| V5 | scrypt with a unique salt per user |

## Still to do before any real use
HTTPS and the Secure cookie flag, session expiry and logout, login rate limiting, CSRF protection, input size limits, error handling and security logging. "Fixed" means the findings above are addressed, not that the app is production ready.

## Demo walkthrough (about 3 minutes)
1. Introduce the lab and say that it runs only on localhost.
2. Run `python3 test_lab.py` and compare the two result blocks.
3. Start vulnerable mode and open `http://127.0.0.1:8000/search?q=<script>alert(1)</script>`. An alert should appear.
4. Show the fix for V1 and V2 in `app.py`.
5. Restart in fixed mode and repeat step 3. The text should display without running.
6. Close with the remaining limitations.
