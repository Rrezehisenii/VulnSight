import argparse

from core.scanner import is_port_open
from core.fingerprint import grab_banner, guess_service_and_version
from core.cve_client import search_cves
from core.risk_engine import classify_risk
from core.report_builder import build_report
from core.fingerprint import extract_cve_query


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="VulnSight - Ethical Vulnerability Intelligence Scanner"
    )

    parser.add_argument(
        "--targets",
        required=True,
        help="Target IP or hostname (comma separated if multiple)"
    )

    parser.add_argument(
        "--ports",
        required=True,
        help="Ports to scan (comma separated, e.g., 22,80,443)"
    )

    parser.add_argument(
        "--out",
        default="reports/report.json",
        help="Output report file (default: reports/report.json)"
    )

    return parser.parse_args()


def main():
    args = parse_arguments()

    targets = [t.strip() for t in args.targets.split(",") if t.strip()]
    ports = [int(p.strip()) for p in args.ports.split(",") if p.strip()]

    all_results = []

    for host in targets:
        for port in ports:
            open_ = is_port_open(host, port)

            if not open_:
                print(f"{host}:{port} -> CLOSED")
                all_results.append({
                    "host": host,
                    "port": port,
                    "open": False
                })
                continue

            banner = grab_banner(host, port)
            info = guess_service_and_version(port, banner)

            version_text = info["version"] if info["version"] else "no-banner"
            print(f"{host}:{port} -> OPEN | {info['service']} | {version_text}")

            cves = []
            risk = "UNKNOWN"

            query = extract_cve_query(info["service"], banner)
           
            if query:
              cves = search_cves(query, limit=5)

            if cves:
                top = cves[0]
                risk = classify_risk(top.get("score"))
                print(
                    f"   -> CVE matches: {len(cves)} | "
                    f"top: {top.get('cve_id')} ({top.get('severity')} {top.get('score')}) | "
                    f"Risk: {risk}"
                )
            else:
              if not query:
               print("   -> CVE matches: 0 (no CVE query)")
              else:
               print(f"   -> CVE matches: 0 (query used: {query})")
               all_results.append({
                "host": host,
                "port": port,
                "open": True,
                "service": info["service"],
                "version": version_text,
                "banner": banner,
                "cves": cves,
                "risk": risk
            })

        html_path = build_report(all_results, args.out)
        print(f"\nReport saved to {args.out}")
        print(f"HTML report saved to {html_path}")


if __name__ == "__main__":
    main()