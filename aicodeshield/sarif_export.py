from datetime import datetime, timezone


SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_INFO_URI = "https://github.com/Taylan361/capstone-project"


def _sarif_level(severity: str) -> str:
    sev = (severity or "warning").lower()
    if sev in {"critical", "high"}:
        return "error"
    if sev == "medium":
        return "warning"
    return "note"


def build_sarif_report(scan_report: dict, repository_url: str | None = None) -> dict:
    """Convert an AICodeShield scan report (findings + OSV advisories) into OASIS SARIF 2.1.0 JSON."""
    rules_by_id: dict[str, dict] = {}
    results: list[dict] = []

    for finding in scan_report.get("findings", []):
        rule_id = str(finding.get("rule_id", "ACS000"))
        title = str(finding.get("title", "Security finding"))
        cwe = str(finding.get("cwe", "CWE-unknown"))
        severity = str(finding.get("severity", "medium"))
        remediation = str(finding.get("remediation", ""))
        file_uri = str(finding.get("file", "unknown"))
        line_num = finding.get("line") if isinstance(finding.get("line"), int) and finding.get("line") >= 1 else 1
        evidence = str(finding.get("evidence", ""))
        taint_trace = finding.get("taint_trace")

        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": title},
                "help": {"text": remediation or title},
                "properties": {
                    "tags": ["security", cwe],
                    "precision": str(finding.get("confidence", "medium")),
                },
            }

        message_text = f"{title}. Evidence: {evidence}"
        if taint_trace:
            message_text += f" | Taint trace: {taint_trace}"

        sarif_result = {
            "ruleId": rule_id,
            "level": _sarif_level(severity),
            "message": {"text": message_text},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": file_uri},
                        "region": {"startLine": line_num},
                    }
                }
            ],
            "properties": {
                "cwe": cwe,
                "severity": severity,
                "confidence": str(finding.get("confidence", "medium")),
            },
        }
        related = finding.get("related_location")
        if isinstance(related, dict) and related.get("file"):
            sarif_result["relatedLocations"] = [
                {
                    "id": 1,
                    "message": {"text": f"Cross-file sink definition in {related['file']}:{related.get('line', 1)}"},
                    "physicalLocation": {
                        "artifactLocation": {"uri": str(related["file"])},
                        "region": {"startLine": int(related.get("line") or 1)},
                    },
                }
            ]
        results.append(sarif_result)

    # Also include confirmed OSV.dev dependency advisories in SARIF output for CI visibility
    for dep in scan_report.get("dependencies", []):
        for adv in dep.get("advisories", []):
            adv_id = str(adv.get("id", "OSV-UNKNOWN"))
            dep_name = str(dep.get("name", "unknown"))
            dep_ver = str(dep.get("pinned_version") or dep.get("declared_version") or "unknown")
            manifest = str(dep.get("manifest", "manifest"))
            adv_sev = str(adv.get("severity", "high"))
            summary = str(adv.get("summary", "Known dependency vulnerability advisory"))
            fixed = ", ".join(adv.get("fixed_versions", [])) or "See advisory"

            if adv_id not in rules_by_id:
                rules_by_id[adv_id] = {
                    "id": adv_id,
                    "name": adv_id,
                    "shortDescription": {"text": f"Vulnerable dependency advisory ({adv_id})"},
                    "help": {"text": f"{summary}. Fixed version(s): {fixed}."},
                    "properties": {"tags": ["security", "supply-chain", "OSV"]},
                }
            results.append({
                "ruleId": adv_id,
                "level": _sarif_level(adv_sev),
                "message": {
                    "text": f"Package '{dep_name}@{dep_ver}' affected by {adv_id} ({summary}). Fixed version(s): {fixed}."
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": manifest},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "ecosystem": str(dep.get("ecosystem", "unknown")),
                    "package": dep_name,
                    "version": dep_ver,
                    "aliases": adv.get("aliases", []),
                },
            })

    sarif_doc = {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AICodeShield",
                        "version": str(scan_report.get("scanner_version", "0.3.0")),
                        "informationUri": repository_url or TOOL_INFO_URI,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                        "properties": {
                            "project": scan_report.get("project", "unknown"),
                            "files_scanned": scan_report.get("files_scanned", 0),
                            "scan_duration_ms": scan_report.get("scan_duration_ms", 0.0),
                        },
                    }
                ],
                "results": results,
            }
        ],
    }
    return sarif_doc


def validate_sarif_structure(sarif_doc: dict) -> tuple[bool, list[str]]:
    """Validate core OASIS SARIF 2.1.0 structural invariants."""
    errors = []
    if sarif_doc.get("version") != "2.1.0":
        errors.append("version must be '2.1.0'")
    if sarif_doc.get("$schema") != SARIF_SCHEMA_URI:
        errors.append("missing or invalid SARIF 2.1.0 $schema")
    runs = sarif_doc.get("runs")
    if not isinstance(runs, list) or not runs:
        errors.append("runs must be a non-empty list")
        return False, errors
    run = runs[0]
    driver = run.get("tool", {}).get("driver", {})
    if not driver.get("name") or not isinstance(driver.get("rules"), list):
        errors.append("tool.driver.name and tool.driver.rules are required")
    results = run.get("results")
    if not isinstance(results, list):
        errors.append("runs[0].results must be a list")
    else:
        for idx, res in enumerate(results):
            if not res.get("ruleId") or res.get("level") not in {"error", "warning", "note", "none"}:
                errors.append(f"result[{idx}] invalid ruleId or level")
            if not res.get("locations"):
                errors.append(f"result[{idx}] missing locations")
    return len(errors) == 0, errors
