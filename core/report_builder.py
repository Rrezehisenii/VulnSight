import json
from datetime import datetime
from jinja2 import Environment, FileSystemLoader


def build_report(results, output_path):
    scan_date = datetime.utcnow().isoformat()

    report = {
        "scan_date": scan_date,
        "findings": results
    }

    # JSON
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=4)

    # HTML
    env = Environment(loader=FileSystemLoader("templates"))
    template = env.get_template("report.html")
    html = template.render(scan_date=scan_date, findings=results)

    html_path = output_path.replace(".json", ".html")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html)

    return html_path