# Security architecture
```mermaid
flowchart LR
 A[Log file or pasted text] --> B[Line parser]
 B --> C[Signature rules: SQLi, XSS, traversal, scanner]
 B --> D[Count rules: failed logins, 404s per IP]
 C --> E[Findings sorted by severity]
 D --> E
 E --> F[On-screen report / CSV text]
```
| Threat to the tool | Control |
|---|---|
| Script hidden in a log line | Output written with textContent only |
| Log data leaking | No server and no network calls with log data |
| Spreadsheet formula injection in CSV | Leading = + - @ is neutralised |

**Limits:** signature matching can miss obfuscated attacks and raise false positives. Count rules use totals per IP across the whole file, not a time window. POST bodies are not in access logs.
