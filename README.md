# LogSentry

A browser-based analyzer for Apache and Nginx access logs, built as a cybersecurity capstone project.

**Live demo:** https://itsmeshravani777-del.github.io/log-analyzer/

## What it detects

| Finding | Severity | How it is detected |
|---|---|---|
| SQL injection | High | Pattern match on the request and user agent |
| Cross-site scripting | High | Pattern match on the request and user agent |
| Path traversal | High | Pattern match on the request and user agent |
| Brute-force login | High | 5 or more POST requests with 401/403 from one IP |
| Scanner tool | Medium | Known tool names such as sqlmap, nikto, gobuster |
| Directory probing | Medium | 5 or more 404 responses from one IP |

## How to use

1. Open the live demo, or open `index.html` in a browser.
2. Paste a log, choose a log file, or click **Load sample**.
3. Click **Analyze log** to see findings and suggested fixes.
4. Click **Show report as CSV** to copy the results.

Logs are analysed in your browser and are not uploaded.

## Run the tests

Requires Node.js.

```bash
node test.js
```

## Project files

- `index.html`: user interface
- `detector.js`: log parser and detection rules
- `test.js`: detection tests
- `SECURITY_ARCHITECTURE.md`: design and security controls
- `TESTING_REPORT.md`: test results

## Limitations

- Pattern matching can miss disguised attacks and can raise false alarms.
- Login and 404 counts cover the whole file, not a time window.
- Request bodies are not recorded in access logs, so they are not checked.

## Responsible use

Only analyse logs from systems you own or are authorised to test. The sample log is made up.
