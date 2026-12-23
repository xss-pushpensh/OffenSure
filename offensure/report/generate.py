"""Report generator: HTML, JSON and SARIF 2.1.0."""
from pathlib import Path
from jinja2 import Environment, FileSystemLoader, select_autoescape
import json

TEMPLATE_DIR = Path(__file__).parent.parent / "templates"

def render_html(findings: list, out_path: str):
    env = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)),
                      autoescape=select_autoescape(["html", "xml"]))
    html = env.get_template("report.html.j2").render(findings=findings)
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    Path(out_path).write_text(html, encoding="utf-8")
    return out_path

def render_json(findings: list, out_path: str):
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    Path(out_path).write_text(json.dumps(findings, indent=2, default=str), encoding="utf-8")
    return out_path

def render_sarif(findings: list, out_path: str):
    rules = {}
    results = []
    for finding in findings:
        score = finding["score"]
        cwe = score.get("cwe") or "CWE-000"
        rule_id = cwe
        rules.setdefault(rule_id, {"id": rule_id, "name": score.get("type") or rule_id,
                                   "shortDescription": {"text": score.get("type") or rule_id},
                                   "properties": {"tags": [f"security", f"external/cwe/{cwe.lower()}"]}})
        crash = finding.get("crash", {})
        crash_path = crash.get("crash_file")
        result = {"ruleId": rule_id,
                  "level": "error" if score.get("tier") in ("P0", "P1") else "warning",
                  "message": {"text": f'{score.get("type", "Finding")} ({cwe})'},
                  "properties": {"priority": score.get("tier"), "score": score.get("score"),
                                 "runtimeReachable": score.get("runtime_reachable")}}
        if crash_path:
            result["locations"] = [{"physicalLocation": {
                "artifactLocation": {"uri": Path(crash_path).name},
                "region": {"startLine": 1}}}]
        results.append(result)
    sarif = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
             "runs": [{"tool": {"driver": {"name": "OffenSure", "version": "0.1.1",
                                           "rules": list(rules.values())}},
                       "results": results}]}
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    Path(out_path).write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    return out_path
