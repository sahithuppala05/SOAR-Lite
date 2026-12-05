# SOAR-Lite: Security Automation & IOC Triage Pipeline

A lightweight Tier 1 SOC automation pipeline that pairs **PowerShell noisy-log pre-filtering** with a **Python threat intelligence enrichment engine** (VirusTotal API v3 + AbuseIPDB API v2) to turn raw authentication, web, and firewall logs into prioritized **JSON**, **Executive PDF**, and optional **Markdown** triage reports.

## Architecture

```text
Raw Security Logs (SSH / UFW / Nginx / Windows 4625)
        │
        ▼
[Stage 1] scripts/filter_logs.ps1
  • Drops benign events, RFC 1918 private IPs, and allowlisted IPs
  • Deduplicates by source IP and counts hit volume -> filtered_events.csv
        │
        ▼
[Stage 2] src/soar_lite.py + src/pdf_report.py
  • Checks 24-hour local IOC cache (saves free-tier API quota)
  • Enriches live via VirusTotal v3 + AbuseIPDB v2 with rate-limit pacing
  • Auto-tags severity (CRITICAL / HIGH / MEDIUM / LOW / CLEAN)
  • Exports structured JSON + Executive PDF Report (and optional Markdown)
```

## Key Features

* **Two-Stage SOC Workflow:** PowerShell pre-filter reduces alert fatigue before Python enrichment runs.
* **Multi-Source Correlation:** Queries both **VirusTotal API v3** and **AbuseIPDB API v2** so single-feed blind spots are caught automatically.
* **Quota-Safe Execution:** Built-in 24-hour local JSON cache and automatic 15.5-second pacing for VirusTotal's 4 req/min free tier.
* **Executive PDF Triage Reports:** Automatically generates a multi-page PDF (`src/pdf_report.py`) featuring an executive summary, KPI metric cards, a vector severity distribution chart, a prioritized IOC matrix, detailed per-IP investigation cards with sample log snippets, and a scoring rubric appendix.
* **Live Windows Event Log Support:** Optional `-FromWindowsSecurityLog` flag parses Windows Security Event ID `4625` (failed logons) directly.

## Quick Start

### 1. Add Your API Keys
Open `.env` in the project root and paste your free keys:

```ini
VT_API_KEY=your_actual_virustotal_key
ABUSEIPDB_API_KEY=your_actual_abuseipdb_key
```

### 2. Install Python Dependencies

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

**Linux / macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Run the Full Two-Stage Pipeline

**Stage 1 — Filter Noisy Logs (PowerShell on Windows):**
```powershell
Unblock-File -Path .\scripts\filter_logs.ps1
.\scripts\filter_logs.ps1 -InputLog .\samples\auth_sample.log -OutputCsv .\samples\filtered_events.csv
```
*(Optional: Parse live Windows Security Event ID 4625 failed logons in an Administrator PowerShell window)*
```powershell
.\scripts\filter_logs.ps1 -FromWindowsSecurityLog -MaxEvents 200 -OutputCsv .\samples\win_4625.csv
```

**Stage 2 — Enrich IOCs & Generate JSON + High-Quality PDF Report:**
```powershell
.\.venv\Scripts\python.exe .\src\soar_lite.py --input .\samples\filtered_events.csv
```

**Optional flags:**
* `--markdown` — Also export a Markdown summary alongside JSON and PDF.
* `--no-pdf` — Skip PDF generation and export JSON only.
* `--no-cache` — Force fresh live API calls instead of reading `cache/ioc_cache.json`.

**Run directly on raw logs (Linux / PowerShell):**
```bash
python src/soar_lite.py --input samples/auth_sample.log --markdown
```

## Sample Output

### Terminal Run
```text
[*] Loaded 2 allowlisted IP(s).
[*] Extracted 4 unique public IPv4 IOC(s) from samples\filtered_events.csv...

  -> 185.220.101.1   | CRITICAL | Events: 6   | VT Malicious: 13   | AbuseIPDB: 100% (cache)
  -> 118.25.6.39     | CLEAN    | Events: 4   | VT Malicious: 0    | AbuseIPDB: 0% (cache)
  -> 45.155.205.233  | CRITICAL | Events: 3   | VT Malicious: 19   | AbuseIPDB: 0% (cache)
  -> 9.9.9.9         | CLEAN    | Events: 1   | VT Malicious: 0    | AbuseIPDB: 0% (cache)

[+] JSON triage report saved to: reports\triage_report_20261205_114525.json
[+] Executive PDF report saved to: reports\triage_report_20261205_114525.pdf
```

### Sample Executive PDF Report & Findings
View the generated 2-page sample report: **[docs/sample_triage_report.pdf](docs/sample_triage_report.pdf)**

From `samples/auth_sample.log` (14 suspicious external log events across 4 unique public IPv4 indicators):

| IP Address | Severity | Hits | VT Malicious | AbuseIPDB Score | ISP / AS Owner | Auto-Tags |
| :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `185.220.101.1` | **CRITICAL** | 6 | 13 | 100% (494 reports) | Artikel10 e.V. (DE) | `tor-exit-node`, `high-frequency-burst`, `known-malicious` |
| `45.155.205.233` | **CRITICAL** | 3 | 19 | 0% | Cloud Technologies LLC trading as Cloud.ru (RU) | `known-malicious` |
| `118.25.6.39` | **CLEAN** | 4 | 0 | 0% (1 report) | Tencent Cloud Computing (Beijing) Co., Ltd (CN) | `no-threat-intel-hits` |
| `9.9.9.9` | **CLEAN** | 1 | 0 | 0% (138 reports) | Quad9 (US) | `no-threat-intel-hits` |

## Severity Auto-Tagging Rubric

| Severity | Criteria | Recommended SOC Action |
| :--- | :--- | :--- |
| **CRITICAL** | VT malicious >= 5 **OR** AbuseIPDB score >= 80 | Block IP at perimeter firewall and escalate to Tier 2. |
| **HIGH** | VT malicious >= 2 **OR** AbuseIPDB score >= 50 | Inspect target host logs for successful auth; consider blocking. |
| **MEDIUM** | VT malicious >= 1 **OR** VT suspicious >= 2 **OR** AbuseIPDB >= 20 | Monitor source IP and correlate with SIEM alerts. |
| **LOW** | Clean threat intel, but event count >= 5 | Verify for scanner noise or misconfiguration. |
| **CLEAN** | No threat intelligence hits and low volume | Baseline telemetry only. |

## Running Unit Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
