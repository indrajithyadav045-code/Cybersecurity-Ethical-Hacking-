# Security architecture

    Log file or pasted text
            |  (stays on the user's device)
            v
    app.js --> analyzer.js (parse, decode, match, count) --> table
    Static host (Vercel) only serves HTML, CSS and JS. No server code or database.

## Detections
| Finding | Rule | Severity |
|---|---|---|
| SQL injection, XSS, path traversal | Signature in the decoded request path | High |
| Brute force | 5+ failed login POSTs (401/403) from one IP within 60s | High |
| Sensitive file probe, scanner user agent | Signature | Medium |
| Directory scanning | 10+ 404 responses from one IP within 60s | Medium |

## Threats and controls
| Threat | Control |
|---|---|
| Malicious log text runs as script | Output uses textContent; CSP allows only same-origin scripts |
| Log data leaves the device | No upload code; CSP `connect-src 'none'` |
| Page framed by another site | CSP `frame-ancestors 'none'` |
| Spreadsheet formula in exported CSV | Cells are quoted and leading formula characters neutralised |
| Huge input freezes the page | 5 MB file limit; lines over 4000 characters skipped |

## Limitations
Signature rules can miss attacks (false negatives) and flag harmless requests (false positives). POST bodies are not in access logs. Only one layer of URL encoding is decoded. Pasted text has no size limit. A finding means "investigate", not "compromised".
