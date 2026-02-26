import requests


def search_cves(keyword: str, limit: int = 5) -> list:
    """
    Lightweight NVD lookup by keyword (e.g., 'OpenSSH 8.2').
    Returns a small list of CVE summaries.
    """
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    params = {
        "keywordSearch": keyword,
        "resultsPerPage": limit,
    }

    try:
        r = requests.get(url, params=params, timeout=10)
        r.raise_for_status()
        data = r.json()
    except Exception:
        return []

    out = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "UNKNOWN")

        # description (short)
        desc = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break

        # CVSS (try v3.1 / v3.0 / v2)
        score = None
        severity = None
        metrics = cve.get("metrics", {})

        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                metric0 = metrics[key][0]
                cvss = metric0.get("cvssData", {})
                score = cvss.get("baseScore")
                severity = cvss.get("baseSeverity") or metric0.get("baseSeverity")
                break

        out.append({
            "cve_id": cve_id,
            "score": score,
            "severity": severity,
            "description": (desc[:180] + "...") if len(desc) > 180 else desc,
        })

    return out