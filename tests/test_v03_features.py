import json
import unittest

from aicodeshield.compliance import build_markdown_audit_report, classify_file_scope
from aicodeshield.intake import evaluate_passive_web_response
from aicodeshield.patch_verifier import verify_patch_candidate
from aicodeshield.sarif_export import build_sarif_report, validate_sarif_structure
from aicodeshield.scanner import redact_line_secrets, scan_sources


class Cycle3FeatureTests(unittest.TestCase):
    def test_multiline_python_ast_taint_propagation(self):
        report = scan_sources("multiline-py", [
            {
                "path": "app/service.py",
                "content": (
                    "def fetch_account(cursor, email):\n"
                    "    sql_query = f'SELECT id, role FROM accounts WHERE email = {email}'\n"
                    "    result = cursor.execute(sql_query)\n"
                    "    return result\n"
                ),
            }
        ])
        sql_findings = [f for f in report["findings"] if f["rule_id"] == "PY003"]
        self.assertEqual(1, len(sql_findings))
        self.assertEqual(3, sql_findings[0]["line"])
        self.assertIn("sql_query", sql_findings[0].get("taint_trace", ""))

    def test_multiline_js_taint_propagation(self):
        report = scan_sources("multiline-js", [
            {
                "path": "src/repo.js",
                "content": (
                    "async function findUser(db, userId) {\n"
                    "  const sql = `SELECT * FROM users WHERE id = ${userId}`;\n"
                    "  return db.query(sql);\n"
                    "}\n"
                ),
            }
        ])
        sql_findings = [f for f in report["findings"] if f["rule_id"] == "JS004"]
        self.assertEqual(1, len(sql_findings))
        self.assertEqual(3, sql_findings[0]["line"])
        self.assertIn("tainted SQL variable 'sql'", sql_findings[0].get("taint_trace", ""))

    def test_cross_file_python_sql_injection_detection(self):
        report = scan_sources("xfile-py", [
            {
                "path": "db_helper.py",
                "content": (
                    "def run_raw_query(cursor, statement):\n"
                    "    return cursor.execute(statement)\n"
                ),
            },
            {
                "path": "routes.py",
                "content": (
                    "from db_helper import run_raw_query\n"
                    "def get_profile(cursor, user_id):\n"
                    "    q = f'SELECT * FROM profiles WHERE id = {user_id}'\n"
                    "    return run_raw_query(cursor, q)\n"
                ),
            },
        ])
        xfile = [f for f in report["findings"] if f["rule_id"] == "XFILE001"]
        self.assertEqual(1, len(xfile))
        self.assertEqual("routes.py", xfile[0]["file"])
        self.assertEqual("db_helper.py", xfile[0]["related_location"]["file"])
        self.assertIn("db_helper.py", xfile[0]["taint_trace"])

    def test_cross_file_js_xss_detection(self):
        report = scan_sources("xfile-js", [
            {
                "path": "dom_helper.js",
                "content": (
                    "function mountBanner(el, htmlContent) {\n"
                    "  el.innerHTML = htmlContent;\n"
                    "}\n"
                    "module.exports = { mountBanner };\n"
                ),
            },
            {
                "path": "search.js",
                "content": (
                    "const { mountBanner } = require('./dom_helper');\n"
                    "function showSearch(el, req) {\n"
                    "  const msg = 'Results for ' + req.query.q;\n"
                    "  mountBanner(el, msg);\n"
                    "}\n"
                ),
            },
        ])
        xfile = [f for f in report["findings"] if f["rule_id"] == "XFILE003"]
        self.assertEqual(1, len(xfile))
        self.assertEqual("search.js", xfile[0]["file"])
        self.assertEqual("dom_helper.js", xfile[0]["related_location"]["file"])

    def test_four_gate_patch_regression_verifier(self):
        # Gate 1..4 PASS on valid parameterized SQL fix
        ok_sql = verify_patch_candidate(
            "app.py",
            "cursor.execute('SELECT id FROM users WHERE id = ?', (user_id,))",
            rule_id="PY003",
        )
        self.assertTrue(ok_sql["syntax_valid"])
        self.assertTrue(ok_sql["security_rescan_passed"])
        self.assertTrue(ok_sql["regression_test_passed"])
        self.assertTrue(ok_sql["accepted_for_review"])
        self.assertTrue(ok_sql["requires_human_approval"])

        # Gate 3 FAIL when patch is syntactically valid & clean but violates PY001 safe parser contract
        bad_reg = verify_patch_candidate("app.py", "value = str(user_input)", rule_id="PY001")
        self.assertTrue(bad_reg["syntax_valid"])
        self.assertTrue(bad_reg["security_rescan_passed"])
        self.assertFalse(bad_reg["regression_test_passed"])
        self.assertFalse(bad_reg["accepted_for_review"])

        # Gate 2 FAIL when patch still leaks a raw secret
        bad_sec = verify_patch_candidate(
            "app.py",
            "api_key = 'sk-leaked-secret-key-1234567890'",
            rule_id="SEC001",
        )
        self.assertFalse(bad_sec["security_rescan_passed"])
        self.assertFalse(bad_sec["accepted_for_review"])

    def test_sarif_2_1_0_export_and_validation(self):
        report = scan_sources("sarif-demo", [
            {"path": "db_helper.py", "content": "def run_q(cur, sql):\n    return cur.execute(sql)\n"},
            {"path": "api.py", "content": "from db_helper import run_q\nrun_q(c, f'SELECT * FROM t WHERE id={x}')\n"},
        ])
        report["dependencies"].append({
            "name": "pyyaml",
            "ecosystem": "PyPI",
            "pinned_version": "5.3.1",
            "manifest": "requirements.txt",
            "advisory_count": 1,
            "advisories": [{
                "id": "GHSA-8q59-q68h-6hv4",
                "severity": "critical",
                "summary": "Improper Input Validation in PyYAML",
                "fixed_versions": ["5.4"],
                "aliases": ["CVE-2020-14343"],
            }],
        })
        sarif = build_sarif_report(report)
        valid, errors = validate_sarif_structure(sarif)
        self.assertTrue(valid, f"SARIF errors: {errors}")
        results = sarif["runs"][0]["results"]
        rule_ids = {r["ruleId"] for r in results}
        self.assertIn("XFILE001", rule_ids)
        self.assertIn("GHSA-8q59-q68h-6hv4", rule_ids)
        xfile_res = next(r for r in results if r["ruleId"] == "XFILE001")
        self.assertTrue(xfile_res.get("relatedLocations"))

    def test_web004_missing_rate_limit_header_is_informational_only(self):
        findings = evaluate_passive_web_response(
            "https://authorized.example.com",
            headers={
                "Content-Security-Policy": "default-src 'self'",
                "X-Content-Type-Options": "nosniff",
                "Strict-Transport-Security": "max-age=31536000",
            },
        )
        self.assertEqual(1, len(findings))
        self.assertEqual("WEB004", findings[0]["rule_id"])
        self.assertEqual("info", findings[0]["severity"])
        self.assertIn("does not prove absence", findings[0]["evidence"])

    def test_enhanced_secret_masking_connection_uri_and_pem(self):
        uri_line = "DB_URL = 'postgresql://admin:SuperSecretPass99@db.internal:5432/prod'"
        masked_uri = redact_line_secrets(uri_line)
        self.assertNotIn("SuperSecretPass99", masked_uri)
        self.assertIn("[REDACTED]", masked_uri)

        pem_line = "-----BEGIN RSA PRIVATE KEY-----"
        self.assertIn("[REDACTED_PRIVATE_KEY_HEADER]", redact_line_secrets(pem_line))

        report = scan_sources("secrets-check", [
            {"path": "cfg.py", "content": uri_line + "\n" + f"k = '{pem_line}'\n"},
        ])
        rule_ids = {f["rule_id"] for f in report["findings"]}
        self.assertIn("SEC002", rule_ids)
        self.assertIn("SEC003", rule_ids)
        self.assertNotIn("SuperSecretPass99", json.dumps(report))

    def test_owasp_nist_enrichment_and_scope_classification(self):
        self.assertEqual("test_or_example", classify_file_scope("tests/test_api.py"))
        self.assertEqual("test_or_example", classify_file_scope("examples/demo/app.js"))
        self.assertEqual("production", classify_file_scope("src/services/auth.py"))

        report = scan_sources("enriched-demo", [
            {"path": "src/auth.py", "content": "def q(c, u):\n    c.execute(f'SELECT * FROM t WHERE id={u}')\n"},
            {"path": "tests/test_auth.py", "content": "secret = 'placeholder-test-secret-123'\n"},
        ])
        self.assertIn("posture", report)
        self.assertIsInstance(report["posture"]["score"], int)
        prod_finding = next(f for f in report["findings"] if f["rule_id"] == "PY003")
        self.assertEqual("A03:2021 Injection", prod_finding["owasp"])
        self.assertEqual("PW.5.1", prod_finding["nist_ssdf"])
        self.assertEqual("production", prod_finding["scope_context"])
        self.assertEqual(3, len(prod_finding["attack_flow"]))

    def test_markdown_executive_audit_report_and_sandbox_proof(self):
        report = scan_sources("audit-demo", [
            {"path": "app.py", "content": "def q(c, u):\n    c.execute(f'SELECT * FROM users WHERE id={u}')\n"},
        ])
        pv = verify_patch_candidate(
            "app.py",
            "c.execute('SELECT * FROM users WHERE id = ?', (u,))",
            rule_id="PY003",
        )
        self.assertIn("SQLite (:memory:) sandbox verified", pv["sandbox_proof"])
        md = build_markdown_audit_report(report, {0: {"hardened_green": "c.execute('SELECT * FROM users WHERE id = ?', (u,))", "patch_validation": pv}})
        self.assertIn("# AICodeShield Executive Security Audit Report", md)
        self.assertIn("A03:2021 Injection", md)
        self.assertIn("PW.5.1", md)


if __name__ == "__main__":
    unittest.main()
