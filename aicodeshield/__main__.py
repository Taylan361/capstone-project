import argparse
import json
from pathlib import Path

from .compliance import build_markdown_audit_report, compute_posture_score
from .dependency_check import check_dependencies
from .sarif_export import build_sarif_report
from .scanner import scan_project


def main() -> int:
    parser = argparse.ArgumentParser(description="Run read-only security checks on a project directory.")
    parser.add_argument("project", type=Path, help="Path to the project directory to scan")
    parser.add_argument("--format", choices=("text", "json", "sarif", "markdown"), default="text", help="Report output format")
    parser.add_argument("--online", action="store_true", help="Enable optional public registry & OSV.dev CVE lookups")
    parser.add_argument("--output", type=Path, help="Optional file path to save the report")
    args = parser.parse_args()

    if not args.project.is_dir():
        parser.error(f"project directory does not exist: {args.project}")

    report = scan_project(args.project)
    if args.online:
        dependencies, lookup_metadata = check_dependencies(report["dependencies"])
        report["dependencies"] = dependencies
        report["dependency_check_status"] = lookup_metadata["status"]
        report["online_lookup"] = lookup_metadata
        report["posture"] = compute_posture_score(report["findings"], dependencies)

    if args.format == "markdown":
        md_doc = build_markdown_audit_report(report)
        if args.output:
            args.output.write_text(md_doc, encoding="utf-8")
        print(md_doc)
        return 0

    if args.format == "sarif":
        sarif_doc = build_sarif_report(report)
        serialized = json.dumps(sarif_doc, indent=2, ensure_ascii=False)
        if args.output:
            args.output.write_text(serialized + "\n", encoding="utf-8")
        print(serialized)
        return 0

    serialized = json.dumps(report, indent=2, ensure_ascii=False)
    if args.output:
        args.output.write_text(serialized + "\n", encoding="utf-8")

    if args.format == "json":
        print(serialized)
    else:
        print(
            f"Scanned: {report['project']} | files: {report['files_scanned']} | "
            f"findings: {len(report['findings'])} | duration: {report['scan_duration_ms']} ms"
        )
        for finding in report["findings"]:
            location = f"{finding['file']}:{finding['line']}"
            print(f"[{finding['severity']}] {finding['rule_id']} {location} — {finding['title']}")
            print(f"  Evidence: {finding['evidence']}")
            if finding.get("taint_trace"):
                print(f"  Taint Trace: {finding['taint_trace']}")
            print(f"  Fix: {finding['remediation']}")
        if report["dependencies"]:
            status_note = report["dependency_check_status"]
            print(f"Dependency inventory: {len(report['dependencies'])} package entries ({status_note})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
