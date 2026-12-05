"""SOAR-Lite: Tier 1 SOC IOC Enrichment & Auto-Tagging Engine.

Ingests filtered CSV output (from scripts/filter_logs.ps1) or raw security logs,
extracts unique public IPv4 IOCs, enriches them via VirusTotal API v3 and
AbuseIPDB API v2 with local caching and rate-limit pacing, auto-tags severity,
and outputs structured JSON + high-quality executive PDF (and optional Markdown)
triage reports.
"""

import argparse
import csv
import ipaddress
import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
from dotenv import load_dotenv

try:
    from src.pdf_report import generate_pdf_report
except ImportError:
    from pdf_report import generate_pdf_report

load_dotenv()

VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
ABUSE_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()

DEFAULT_CACHE_FILE = Path("cache/ioc_cache.json")
DEFAULT_ALLOWLIST_FILE = Path("config/allowlist.txt")
CACHE_TTL_SECONDS = 86400  # 24 hours
VT_MIN_DELAY_SECONDS = 15.5  # Safe pacing for VirusTotal free tier (4 req/min)

IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SUSPICIOUS_RAW_PATTERN = re.compile(
    r"Failed password|Invalid user|BLOCK|DENY|401|403|EventID=4625",
    re.IGNORECASE,
)


def is_public_ip(ip_str: str) -> bool:
    """Return True if ip_str is a valid globally routable IPv4 address."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj.is_global
    except ValueError:
        return False


def load_allowlist(allowlist_path: Path) -> set[str]:
    """Load allowlisted IPs from a text file, ignoring comments and blank lines."""
    if not allowlist_path.exists():
        return set()
    allowed: set[str] = set()
    for line in allowlist_path.read_text(encoding="utf-8").splitlines():
        cleaned = line.strip()
        if cleaned and not cleaned.startswith("#"):
            allowed.add(cleaned)
    return allowed


def load_cache(cache_file: Path = DEFAULT_CACHE_FILE) -> dict[str, Any]:
    """Load local IOC enrichment cache from disk."""
    if cache_file.exists():
        try:
            return json.loads(cache_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {}
    return {}


def save_cache(cache: dict[str, Any], cache_file: Path = DEFAULT_CACHE_FILE) -> None:
    """Persist IOC enrichment cache to disk."""
    cache_file.parent.mkdir(parents=True, exist_ok=True)
    cache_file.write_text(json.dumps(cache, indent=2), encoding="utf-8")


def extract_iocs(
    input_path: Path,
    allowlist: set[str] | None = None,
    filter_raw_lines: bool = True,
) -> dict[str, dict[str, Any]]:
    """Extract unique public IPv4 addresses and event counts from CSV or raw logs."""
    allowlist = allowlist or set()
    iocs: dict[str, dict[str, Any]] = {}

    if input_path.suffix.lower() == ".csv":
        with input_path.open("r", encoding="utf-8-sig", errors="ignore") as f:
            reader = csv.DictReader(f)
            for row in reader:
                ip = (row.get("SourceIP") or "").strip()
                if is_public_ip(ip) and ip not in allowlist:
                    try:
                        count = int(row.get("EventCount") or 1)
                    except ValueError:
                        count = 1
                    iocs[ip] = {
                        "event_count": count,
                        "sample_event": (row.get("SampleEvent") or "").strip(),
                    }
    else:
        with input_path.open("r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if filter_raw_lines and not SUSPICIOUS_RAW_PATTERN.search(line):
                    continue
                for ip in IP_REGEX.findall(line):
                    if is_public_ip(ip) and ip not in allowlist:
                        if ip not in iocs:
                            iocs[ip] = {"event_count": 0, "sample_event": line.strip()}
                        iocs[ip]["event_count"] += 1

    return iocs


def query_virustotal(ip: str, api_key: str | None = None) -> dict[str, Any]:
    """Query VirusTotal API v3 for IP reputation metadata."""
    key = api_key if api_key is not None else VT_API_KEY
    if not key or key == "your_virustotal_api_key_here":
        return {"error": "Missing or placeholder VT_API_KEY"}

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": key, "accept": "application/json"}

    try:
        resp = requests.get(url, headers=headers, timeout=15)
        if resp.status_code == 200:
            attrs = resp.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "country": attrs.get("country", "Unknown"),
                "as_owner": attrs.get("as_owner", "Unknown"),
                "network": attrs.get("network", "Unknown"),
            }
        if resp.status_code == 429:
            return {"error": "HTTP 429 Rate Limit Exceeded"}
        return {"error": f"HTTP {resp.status_code}"}
    except requests.RequestException as exc:
        return {"error": str(exc)}


def query_abuseipdb(ip: str, api_key: str | None = None) -> dict[str, Any]:
    """Query AbuseIPDB API v2 check endpoint for IP abuse reports."""
    key = api_key if api_key is not None else ABUSE_API_KEY
    if not key or key == "your_abuseipdb_api_key_here":
        return {"error": "Missing or placeholder ABUSEIPDB_API_KEY"}

    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": key, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}

    try:
        resp = requests.get(url, headers=headers, params=params, timeout=15)
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            return {
                "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                "total_reports": data.get("totalReports", 0),
                "country_code": data.get("countryCode", "Unknown"),
                "isp": data.get("isp", "Unknown"),
                "usage_type": data.get("usageType", "Unknown"),
                "domain": data.get("domain", "Unknown"),
                "is_tor": bool(data.get("isTor", False)),
            }
        if resp.status_code == 429:
            return {"error": "HTTP 429 Rate Limit Exceeded"}
        return {"error": f"HTTP {resp.status_code}"}
    except requests.RequestException as exc:
        return {"error": str(exc)}


def classify_severity(
    vt: dict[str, Any],
    abuse: dict[str, Any],
    event_count: int,
) -> tuple[str, list[str], str]:
    """Assign deterministic Tier 1 triage severity, tags, and recommended action."""
    vt_mal = int(vt.get("malicious", 0) or 0)
    vt_susp = int(vt.get("suspicious", 0) or 0)
    abuse_score = int(abuse.get("abuse_confidence_score", 0) or 0)
    tags: list[str] = []

    if abuse.get("is_tor"):
        tags.append("tor-exit-node")
    if event_count >= 5:
        tags.append("high-frequency-burst")

    if vt_mal >= 5 or abuse_score >= 80:
        tags.append("known-malicious")
        return "CRITICAL", tags, "Block IP at perimeter firewall and escalate to Tier 2."
    if vt_mal >= 2 or abuse_score >= 50:
        tags.append("likely-malicious")
        return "HIGH", tags, "Inspect target host logs for successful auth; consider blocking."
    if vt_mal >= 1 or vt_susp >= 2 or abuse_score >= 20:
        tags.append("suspicious-reputation")
        return "MEDIUM", tags, "Monitor source IP and correlate with SIEM alerts."
    if event_count >= 5:
        return "LOW", tags, "High hit count with clean intel; verify for misconfiguration or scanner."

    tags.append("no-threat-intel-hits")
    return "CLEAN", tags, "No action required; log for baseline telemetry."


def build_markdown_summary(report: dict[str, Any]) -> str:
    """Render a concise SOC analyst triage report in Markdown."""
    summary = report["severity_summary"]
    lines = [
        "# SOAR-Lite Triage Report",
        "",
        f"- **Generated (UTC):** `{report['generated_at_utc']}`",
        f"- **Input Source:** `{report['input_file']}`",
        f"- **Unique Public IOCs:** `{report['total_unique_public_iocs']}`",
        f"- **Severity Breakdown:** CRITICAL={summary['CRITICAL']} | HIGH={summary['HIGH']} | MEDIUM={summary['MEDIUM']} | LOW={summary['LOW']} | CLEAN={summary['CLEAN']}",
        "",
        "## Enriched Findings",
        "",
        "| IP Address | Severity | Events | VT Malicious | Abuse Score | ISP / AS Owner | Tags | Recommended Action |",
        "| :--- | :--- | :---: | :---: | :---: | :--- | :--- | :--- |",
    ]

    for item in report["findings"]:
        vt = item["virustotal"]
        ab = item["abuseipdb"]
        vt_mal = vt.get("malicious", vt.get("error", "N/A"))
        ab_score = f"{ab['abuse_confidence_score']}%" if "abuse_confidence_score" in ab else ab.get("error", "N/A")
        owner = ab.get("isp") or vt.get("as_owner") or "Unknown"
        tags = ", ".join(item["tags"]) if item["tags"] else "-"
        lines.append(
            f"| `{item['ioc']}` | **{item['severity']}** | {item['event_count']} | {vt_mal} | {ab_score} | {owner} | `{tags}` | {item['recommended_action']} |"
        )

    lines.append("")
    return "\n".join(lines)


def run_pipeline(
    input_path: Path,
    output_path: Path | None = None,
    allowlist_path: Path = DEFAULT_ALLOWLIST_FILE,
    cache_file: Path = DEFAULT_CACHE_FILE,
    use_cache: bool = True,
    export_pdf: bool = True,
    export_markdown: bool = False,
) -> dict[str, Any]:
    """Run full IOC extraction, enrichment, tagging, and report export."""
    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")

    allowlist = load_allowlist(allowlist_path)
    iocs = extract_iocs(input_path, allowlist=allowlist)
    cache = load_cache(cache_file) if use_cache else {}
    now_ts = time.time()

    enriched_results: list[dict[str, Any]] = []
    last_vt_call = 0.0

    print(f"[*] Loaded {len(allowlist)} allowlisted IP(s).")
    print(f"[*] Extracted {len(iocs)} unique public IPv4 IOC(s) from {input_path}...\n")

    for ip, meta in iocs.items():
        cached = cache.get(ip) if use_cache else None
        if cached and (now_ts - cached.get("cached_at", 0)) < CACHE_TTL_SECONDS:
            vt_data = cached["virustotal"]
            abuse_data = cached["abuseipdb"]
            source = "cache"
        else:
            elapsed = time.time() - last_vt_call
            if last_vt_call > 0 and elapsed < VT_MIN_DELAY_SECONDS:
                wait_time = VT_MIN_DELAY_SECONDS - elapsed
                print(f"[*] Rate-limit pacing: waiting {wait_time:.1f}s before querying {ip}...")
                time.sleep(wait_time)

            vt_data = query_virustotal(ip)
            last_vt_call = time.time()
            abuse_data = query_abuseipdb(ip)
            source = "live_api"

            # Cache only when both APIs succeeded cleanly
            if "error" not in vt_data and "error" not in abuse_data:
                cache[ip] = {
                    "cached_at": time.time(),
                    "virustotal": vt_data,
                    "abuseipdb": abuse_data,
                }
                save_cache(cache, cache_file)

        severity, tags, action = classify_severity(vt_data, abuse_data, meta["event_count"])

        enriched_results.append({
            "ioc": ip,
            "ioc_type": "ipv4",
            "severity": severity,
            "tags": tags,
            "recommended_action": action,
            "data_source": source,
            "event_count": meta["event_count"],
            "sample_event": meta["sample_event"],
            "virustotal": vt_data,
            "abuseipdb": abuse_data,
        })

        vt_display = vt_data.get("malicious", vt_data.get("error", "N/A"))
        ab_display = (
            f"{abuse_data['abuse_confidence_score']}%"
            if "abuse_confidence_score" in abuse_data
            else abuse_data.get("error", "N/A")
        )
        print(
            f"  -> {ip:<15} | {severity:<8} | Events: {meta['event_count']:<3} | "
            f"VT Malicious: {str(vt_display):<4} | AbuseIPDB: {ab_display} ({source})"
        )

    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "CLEAN": 4}
    enriched_results.sort(key=lambda x: (severity_order.get(x["severity"], 5), -x["event_count"]))

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    final_output = output_path if output_path else Path(f"reports/triage_report_{timestamp}.json")
    final_output.parent.mkdir(parents=True, exist_ok=True)

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_file": str(input_path),
        "total_unique_public_iocs": len(enriched_results),
        "severity_summary": {
            lvl: sum(1 for r in enriched_results if r["severity"] == lvl)
            for lvl in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "CLEAN"]
        },
        "findings": enriched_results,
    }

    final_output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\n[+] JSON triage report saved to: {final_output}")

    if export_pdf:
        pdf_path = final_output.with_suffix(".pdf")
        generate_pdf_report(report, pdf_path)
        print(f"[+] Executive PDF report saved to: {pdf_path}")

    if export_markdown:
        md_path = final_output.with_suffix(".md")
        md_path.write_text(build_markdown_summary(report), encoding="utf-8")
        print(f"[+] Markdown analyst summary saved to: {md_path}")

    return report


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="SOAR-Lite: IOC Enrichment & Automated Tier 1 SOC Triage Engine"
    )
    parser.add_argument(
        "-i", "--input",
        required=True,
        help="Path to filtered CSV (from filter_logs.ps1) or raw security log file",
    )
    parser.add_argument(
        "-o", "--output",
        default=None,
        help="Custom output path for the JSON report (default: reports/triage_report_<timestamp>.json)",
    )
    parser.add_argument(
        "--allowlist",
        default=str(DEFAULT_ALLOWLIST_FILE),
        help="Path to allowlist file (default: config/allowlist.txt)",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Bypass local 24h cache and force fresh API lookups",
    )
    parser.add_argument(
        "--no-pdf",
        action="store_true",
        help="Skip generating the executive PDF triage report (enabled by default)",
    )
    parser.add_argument(
        "--markdown",
        action="store_true",
        help="Also export a Markdown analyst summary alongside JSON and PDF",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    run_pipeline(
        input_path=Path(args.input),
        output_path=Path(args.output) if args.output else None,
        allowlist_path=Path(args.allowlist),
        use_cache=not args.no_cache,
        export_pdf=not args.no_pdf,
        export_markdown=args.markdown,
    )


if __name__ == "__main__":
    main()
