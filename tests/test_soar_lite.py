from pathlib import Path
from unittest.mock import MagicMock, patch

from src.pdf_report import generate_pdf_report
from src.soar_lite import (
    classify_severity,
    extract_iocs,
    is_public_ip,
    query_abuseipdb,
    query_virustotal,
    run_pipeline,
)


def test_is_public_ip():
    assert is_public_ip("185.220.101.1") is True
    assert is_public_ip("9.9.9.9") is True
    assert is_public_ip("192.168.1.10") is False
    assert is_public_ip("10.0.0.1") is False
    assert is_public_ip("127.0.0.1") is False
    assert is_public_ip("172.16.0.5") is False
    assert is_public_ip("999.999.1.1") is False
    assert is_public_ip("not-an-ip") is False


def test_extract_iocs_from_sample_log():
    sample_log = Path("samples/auth_sample.log")
    iocs = extract_iocs(sample_log, allowlist={"8.8.8.8", "1.1.1.1"})
    assert set(iocs.keys()) == {
        "185.220.101.1",
        "45.155.205.233",
        "118.25.6.39",
        "9.9.9.9",
    }
    assert iocs["185.220.101.1"]["event_count"] == 6
    assert iocs["118.25.6.39"]["event_count"] == 4
    assert iocs["45.155.205.233"]["event_count"] == 3
    assert iocs["9.9.9.9"]["event_count"] == 1


def test_classify_severity_tiers():
    sev, tags, _ = classify_severity({"malicious": 10}, {"abuse_confidence_score": 95, "is_tor": True}, 6)
    assert sev == "CRITICAL"
    assert "tor-exit-node" in tags
    assert "high-frequency-burst" in tags

    sev, _, _ = classify_severity({"malicious": 3}, {"abuse_confidence_score": 40}, 2)
    assert sev == "HIGH"

    sev, _, _ = classify_severity({"malicious": 1}, {"abuse_confidence_score": 10}, 1)
    assert sev == "MEDIUM"

    sev, _, _ = classify_severity({"malicious": 0}, {"abuse_confidence_score": 0}, 7)
    assert sev == "LOW"

    sev, _, _ = classify_severity({"malicious": 0}, {"abuse_confidence_score": 0}, 1)
    assert sev == "CLEAN"


@patch("src.soar_lite.requests.get")
def test_query_virustotal_success(mock_get):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 8, "suspicious": 1, "harmless": 60, "undetected": 15},
                "country": "DE",
                "as_owner": "Example ASN",
                "network": "185.220.101.0/24",
            }
        }
    }
    mock_get.return_value = mock_resp

    result = query_virustotal("185.220.101.1", api_key="dummy_key")
    assert result["malicious"] == 8
    assert result["country"] == "DE"


@patch("src.soar_lite.requests.get")
def test_query_abuseipdb_success(mock_get):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "data": {
            "abuseConfidenceScore": 100,
            "totalReports": 412,
            "countryCode": "CN",
            "isp": "Tencent Cloud",
            "usageType": "Data Center/Web Hosting/Transit",
            "domain": "tencent.com",
            "isTor": False,
        }
    }
    mock_get.return_value = mock_resp

    result = query_abuseipdb("118.25.6.39", api_key="dummy_key")
    assert result["abuse_confidence_score"] == 100
    assert result["total_reports"] == 412


def test_generate_pdf_report_creates_valid_pdf(tmp_path):
    sample_report = {
        "generated_at_utc": "2026-12-05T11:45:25.300665+00:00",
        "input_file": "samples/filtered_events.csv",
        "total_unique_public_iocs": 2,
        "severity_summary": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "CLEAN": 1},
        "findings": [
            {
                "ioc": "185.220.101.1",
                "ioc_type": "ipv4",
                "severity": "CRITICAL",
                "tags": ["tor-exit-node", "high-frequency-burst", "known-malicious"],
                "recommended_action": "Block IP at perimeter firewall and escalate to Tier 2.",
                "data_source": "live_api",
                "event_count": 6,
                "sample_event": "Dec 05 10:02:01 web01 sshd[1055]: Failed password for invalid user root from 185.220.101.1",
                "virustotal": {
                    "malicious": 13,
                    "suspicious": 1,
                    "harmless": 58,
                    "undetected": 20,
                    "country": "DE",
                    "as_owner": "Artikel10 e.V.",
                    "network": "185.220.101.0/24",
                },
                "abuseipdb": {
                    "abuse_confidence_score": 100,
                    "total_reports": 1420,
                    "country_code": "DE",
                    "isp": "Artikel10 e.V.",
                    "usage_type": "Data Center/Web Hosting/Transit",
                    "domain": "artikel10.org",
                    "is_tor": True,
                },
            },
            {
                "ioc": "9.9.9.9",
                "ioc_type": "ipv4",
                "severity": "CLEAN",
                "tags": ["no-threat-intel-hits"],
                "recommended_action": "No action required; log for baseline telemetry.",
                "data_source": "live_api",
                "event_count": 1,
                "sample_event": 'Dec 05 10:05:19 nginx[881]: 9.9.9.9 - - "GET /admin HTTP/1.1" 403 162',
                "virustotal": {
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 74,
                    "undetected": 18,
                    "country": "US",
                    "as_owner": "Quad9",
                    "network": "9.9.9.0/24",
                },
                "abuseipdb": {
                    "abuse_confidence_score": 0,
                    "total_reports": 0,
                    "country_code": "US",
                    "isp": "Quad9",
                    "usage_type": "Fixed Line ISP",
                    "domain": "quad9.net",
                    "is_tor": False,
                },
            },
        ],
    }
    out_pdf = tmp_path / "triage_report.pdf"
    generate_pdf_report(sample_report, out_pdf)

    assert out_pdf.exists()
    raw = out_pdf.read_bytes()
    assert raw.startswith(b"%PDF-")
    assert len(raw) > 2500


@patch("src.soar_lite.time.sleep")
@patch("src.soar_lite.query_abuseipdb")
@patch("src.soar_lite.query_virustotal")
def test_run_pipeline_generates_json_and_pdf_by_default(mock_vt, mock_ab, mock_sleep, tmp_path):
    mock_vt.return_value = {
        "malicious": 13,
        "suspicious": 0,
        "harmless": 60,
        "undetected": 15,
        "country": "DE",
        "as_owner": "Example ASN",
        "network": "185.220.101.0/24",
    }
    mock_ab.return_value = {
        "abuse_confidence_score": 100,
        "total_reports": 250,
        "country_code": "DE",
        "isp": "Example ISP",
        "usage_type": "Data Center",
        "domain": "example.org",
        "is_tor": True,
    }

    out_json = tmp_path / "test_report.json"
    cache_file = tmp_path / "ioc_cache.json"
    run_pipeline(
        input_path=Path("samples/auth_sample.log"),
        output_path=out_json,
        allowlist_path=Path("config/allowlist.txt"),
        cache_file=cache_file,
        use_cache=True,
        export_pdf=True,
        export_markdown=True,
    )

    assert out_json.exists()
    assert out_json.with_suffix(".pdf").exists()
    assert out_json.with_suffix(".md").exists()
    assert out_json.with_suffix(".pdf").read_bytes().startswith(b"%PDF-")
