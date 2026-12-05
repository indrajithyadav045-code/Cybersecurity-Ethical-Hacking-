# Demo video script (about 3 minutes)
1. Problem: attacks leave traces in server logs that are hard to spot by eye.
2. Open the live site and press **Try sample data**.
3. Explain two findings, for example SQL injection and brute force.
4. Show the severity filters, open one evidence panel and export the CSV. Then paste a normal log line and show that there are no findings.
5. Show `analyzer.js` and the architecture document.
6. Run `node --test tests/*.test.js`.
7. State the limitations and that only authorised logs are analysed.
