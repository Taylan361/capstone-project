import json
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aicodeshield.ai_remediation import _clean_findings, explain_findings
from aicodeshield.sarif_export import build_sarif_report, validate_sarif_structure
from aicodeshield.scanner import redact_line_secrets, scan_project, scan_sources
from server import build_github_scan_report


EXTERNAL_OSS_REPOS = [
    ("pallets/markupsafe", "https://github.com/pallets/markupsafe", "Python"),
    ("jpadilla/pyjwt", "https://github.com/jpadilla/pyjwt", "Python"),
    ("psf/requests", "https://github.com/psf/requests", "Python"),
    ("expressjs/express", "https://github.com/expressjs/express", "Node.js"),
    ("axios/axios", "https://github.com/axios/axios", "Node.js"),
]

SECRET_MASKING_CORPUS = [
    ("OpenAI/DeepSeek key", "api_key = 'sk-proj-99887766554433221100aabbcc'", "sk-proj-99887766554433221100aabbcc"),
    ("GitHub PAT (ghp)", "gh_tok = 'ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456'", "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456"),
    ("GitHub OAuth (gho)", "oauth = 'gho_11223344556677889900aabbccddeeff'", "gho_11223344556677889900aabbccddeeff"),
    ("AWS Access Key ID", "aws_id = 'AKIAIOSFODNN7EXAMPLE'", "AKIAIOSFODNN7EXAMPLE"),
    ("Slack Bot Token", "slack = 'xoxb-1234567890-123456789012-AbCdEfGhIjKl'", "xoxb-1234567890-123456789012-AbCdEfGhIjKl"),
    ("Google API Key", "gkey = 'AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe'", "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"),
    ("JWT Bearer Token", "auth = 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'", "eyJhbGciOiJIUzI1NiJ9"),
    ("PostgreSQL URI", "DB_URL = 'postgresql://admin:PgSecretPass42@db.prod:5432/main'", "PgSecretPass42"),
    ("MySQL URI", "MYSQL = 'mysql://root:MySqlRoot99@10.0.0.5:3306/shop'", "MySqlRoot99"),
    ("MongoDB SRV URI", "MONGO = 'mongodb+srv://appuser:MongoVault88@cluster0.example/db'", "MongoVault88"),
    ("Redis URI", "REDIS = 'redis://default:RedisAuth77@cache.local:6379/0'", "RedisAuth77"),
    ("AMQP URI", "BROKER = 'amqp://mq:RabbitSecret66@broker.local:5672/'", "RabbitSecret66"),
    ("RSA Private Key PEM", "PEM = '-----BEGIN RSA PRIVATE KEY-----'", "BEGIN RSA PRIVATE KEY"),
    ("EC Private Key PEM", "EC_PEM = '-----BEGIN EC PRIVATE KEY-----'", "BEGIN EC PRIVATE KEY"),
    ("OpenSSH Private Key", "SSH_PEM = '-----BEGIN OPENSSH PRIVATE KEY-----'", "BEGIN OPENSSH PRIVATE KEY"),
    ("Compound stripe_secret", "stripe_secret = 'whsec_test_9876543210abcdef'", "whsec_test_9876543210abcdef"),
    ("Compound db_password", "db_password = 'SuperComplexPassword!2026'", "SuperComplexPassword!2026"),
    ("Compound jwt_token", "jwt_token = 'internal-signing-secret-xyz987'", "internal-signing-secret-xyz987"),
    ("Compound client_secret", "client_secret = 'oauth2-client-secret-778899'", "oauth2-client-secret-778899"),
    ("Compound access_key", "aws_access_key = 'prod-access-secret-445566'", "prod-access-secret-445566"),
]


def evaluate_external_repos():
    results = []
    for name, url, lang in EXTERNAL_OSS_REPOS:
        t0 = time.perf_counter()
        try:
            rep = build_github_scan_report(url, online_lookup=True)
            total_ms = round((time.perf_counter() - t0) * 1000, 2)
            rule_counts = dict(Counter(f["rule_id"] for f in rep["findings"]))
            sarif = build_sarif_report(rep, repository_url=url)
            sarif_ok, _ = validate_sarif_structure(sarif)
            advisory_total = sum(d.get("advisory_count", 0) for d in rep["dependencies"])
            results.append({
                "repository": name,
                "language": lang,
                "archive_bytes": rep["github_intake"]["archive_bytes"],
                "fetch_ms": rep["github_intake"]["fetch_duration_ms"],
                "static_scan_ms": rep["scan_duration_ms"],
                "total_pipeline_ms": total_ms,
                "files_scanned": rep["files_scanned"],
                "findings_count": len(rep["findings"]),
                "rule_breakdown": rule_counts,
                "dependencies_count": len(rep["dependencies"]),
                "osv_advisories": advisory_total,
                "sarif_valid": sarif_ok,
                "sample_findings": [
                    {"rule_id": f["rule_id"], "file": f["file"], "line": f["line"], "evidence": f["evidence"][:100]}
                    for f in rep["findings"][:5]
                ],
            })
        except Exception as exc:
            results.append({"repository": name, "language": lang, "error": str(exc)})
    return results


def evaluate_secret_masking():
    masked_ok = 0
    leaks = []
    for label, line_text, raw_secret in SECRET_MASKING_CORPUS:
        redacted = redact_line_secrets(line_text)
        scan_rep = scan_sources("secret-test", [{"path": "sec.py", "content": line_text + "\n"}])
        sarif_text = json.dumps(build_sarif_report(scan_rep))
        cleaned_ai = json.dumps(_clean_findings(scan_rep["findings"]))
        leaked = (
            raw_secret in redacted
            or raw_secret in json.dumps(scan_rep)
            or raw_secret in sarif_text
            or raw_secret in cleaned_ai
        )
        if leaked:
            leaks.append(label)
        else:
            masked_ok += 1
    return {
        "total_secret_patterns": len(SECRET_MASKING_CORPUS),
        "fully_redacted": masked_ok,
        "leaks": leaks,
        "effectiveness_rate": round(masked_ok / len(SECRET_MASKING_CORPUS), 4),
    }


def evaluate_deepseek_api_runs():
    demo_rep = scan_project(ROOT / "examples" / "demo-project")
    acikli_path = Path("/Users/taylanalpcaki/Desktop/acikli-site")
    acikli_rep = scan_project(acikli_path) if acikli_path.is_dir() else demo_rep

    batches = [
        ("Run 1 (Small: 2 findings — demo-project)", demo_rep["findings"][:2]),
        ("Run 2 (Medium: 5 findings — demo-project)", demo_rep["findings"][:5]),
        ("Run 3 (Full: 9 findings — acikli-site e-commerce)", acikli_rep["findings"][:9]),
    ]
    runs = []
    for label, batch in batches:
        res = explain_findings(batch)
        tel = res["telemetry"]
        validations = [r.get("patch_validation", {}) for r in res["reviews"] if r.get("item_type") == "finding"]
        syntax_ok = sum(1 for v in validations if v.get("syntax_valid"))
        rescan_ok = sum(1 for v in validations if v.get("security_rescan_passed"))
        reg_ok = sum(1 for v in validations if v.get("regression_test_passed"))
        fallback_used = sum(1 for v in validations if v.get("fallback_used_after_rejection"))
        runs.append({
            "run": label,
            "findings_sent": len(batch),
            "reviews_returned": len(validations),
            "model": tel["model"],
            "temperature": tel["temperature"],
            "latency_ms": tel["latency_ms"],
            "prompt_tokens": tel["prompt_tokens"],
            "completion_tokens": tel["completion_tokens"],
            "total_tokens": tel["total_tokens"],
            "estimated_cost_usd": tel["estimated_cost_usd"],
            "syntax_passed": syntax_ok,
            "rescan_passed": rescan_ok,
            "regression_passed": reg_ok,
            "fallback_triggered": fallback_used,
        })
    latencies = [r["latency_ms"] for r in runs]
    costs = [r["estimated_cost_usd"] for r in runs]
    return {
        "runs": runs,
        "summary": {
            "min_latency_ms": min(latencies),
            "avg_latency_ms": round(sum(latencies) / len(latencies), 2),
            "max_latency_ms": max(latencies),
            "avg_cost_per_scan_usd": round(sum(costs) / len(costs), 6),
            "projected_cost_per_1000_scans_usd": round((sum(costs) / len(costs)) * 1000, 4),
        },
    }


def main():
    output = {
        "external_oss_repositories": evaluate_external_repos(),
        "secret_masking_evaluation": evaluate_secret_masking(),
        "deepseek_api_evaluation": evaluate_deepseek_api_runs(),
    }
    print(json.dumps(output, indent=2))
    out_file = Path("/Users/taylanalpcaki/.gemini/antigravity/brain/d5f7b8d3-55fb-4582-a31d-1dd944e3f79e/scratch/cycle3_eval_results.json")
    out_file.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
