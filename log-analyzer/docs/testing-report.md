# Testing report
Run in an AI sandbox on 5 December 2026. Rerun before submitting.

- Unit tests: 11 passed, 0 failed (output below).
- Browser test (headless Chromium, local server with the same headers as `vercel.json`): the sample gave 6 findings at 1200px and 375px widths with no horizontal overflow; the Medium filter showed 2; CSV export had a header and 6 rows; unreadable input showed a message; no console errors or script dialogs.
- Drag and drop was not tested automatically.
- Not tested: large real-world logs, other browsers, real mobile devices.
- All test data is fictional and uses documentation IP ranges.

```
ok 1 - normal traffic has no findings
ok 2 - SQL injection
ok 3 - XSS
ok 4 - path traversal
ok 5 - sensitive file
ok 6 - scanner agent
ok 7 - 5 failed logins
ok 8 - 4 failed logins ignored
ok 9 - failures spread over more than 60s ignored
ok 10 - 10 not-found responses
ok 11 - bad lines are counted
# tests 11
# pass 11
# fail 0
```
