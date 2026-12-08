# AICodeShield (v0.3) — AI-Powered Automated Software Security Analysis Platform

A local-first, read-only security analysis platform for Python, JavaScript/TypeScript, Java, C/C++, and HTML repositories as well as authorized web endpoints. The scanner never executes target project code or package lifecycle scripts. Version 0.3 adds multi-line Python AST & JavaScript taint propagation, two-pass cross-file sink tracking (`XFILE001`–`XFILE003`), arbitrary file overwrite & path traversal rules (`PY007`, `JS006`, `JAVA001`), DLL / shared-library injection rules (`PY008`, `JAVA005`, `CPP001`), unprotected `/admin` & debug exposure rules (`PY009`, `JS007`, `JAVA006`), a 14-point non-destructive authorized website security audit (`WEB001`–`WEB014` with bare-domain input support), OWASP Top 10 & NIST SSDF compliance mapping, a 4-gate automated patch regression verification engine (`Syntax -> Security Re-Scan -> Isolated Regression Test -> Human Approval`), OASIS SARIF 2.1.0 & Markdown executive audit export, a 60-case independent benchmark, and live evaluation across 5 external open-source GitHub repositories.

## Module Structure

- `aicodeshield/scanner.py` — Two-pass hybrid Python AST (`_PythonSecurityAstVisitor`) & JavaScript/TypeScript/Java/C/C++/HTML analyzer (`PY001`–`PY009`, `JS001`–`JS007`, `JAVA001`–`JAVA006`, `CPP001`, `SEC001`–`SEC003`, `PKG001`–`PKG002`, `XFILE001`–`XFILE003`), multi-line and cross-file taint propagation, 20-pattern secret masking, and manifest/lockfile inventory.
- `aicodeshield/compliance.py` — OWASP Top 10 (2021) & NIST SSDF (SP 800-218) compliance mapping, 3-step attack-flow explainers, `0–100` Security Posture Score calculator, production vs. test/example scope classifier, and Markdown Executive Security Audit generator.
- `aicodeshield/dependency_check.py` — Public registry lookups (npm, PyPI) and batch CVE/GHSA queries via `https://api.osv.dev/v1/querybatch` and `/v1/vulns/<id>`.
- `aicodeshield/intake.py` — SSRF validator (`validate_safe_public_url`), bounded in-memory GitHub ZIP archive extractor (`fetch_github_repository` with Zip-Slip & symlink protection), and explicit-authorization 14-point non-destructive website security auditor (`inspect_website_passive`, `WEB001`–`WEB014`: CSP/HSTS/X-Content-Type-Options, informational `WEB004` rate-limit check, cookie flags, TLS protocol & certificate expiry, server/CMS banner disclosure, exposed `/admin` & `robots.txt` paths, CORS, Clickjacking, `Referrer-Policy`/`Permissions-Policy`, forms/CSRF/file-upload/mixed-content/source-maps, and `security.txt`).
- `aicodeshield/patch_verifier.py` — 4-gate untrusted AI patch verifier (`verify_patch_candidate`): Python AST/bytecode, `node --check`, or Java/C++ delimiter syntax verification, secondary security re-scan, isolated regression test execution, and mandatory human approval flag.
- `aicodeshield/sarif_export.py` — OASIS SARIF 2.1.0 generator (`build_sarif_report`) and structural validator (`validate_sarif_structure`), integrated with `.github/workflows/aicodeshield-ci.yml`.
- `aicodeshield/ai_remediation.py` — DeepSeek API (`deepseek-chat`, `temperature=0.1`) integration with outbound secret redaction, side-by-side Red/Green candidate diff generation, 4-gate validation, and latency/token/cost telemetry.
- `server.py` — Local HTTP backend (`http://127.0.0.1:8765`) serving `/api/scan`, `/api/scan/github`, `/api/scan/website`, `/api/ai/remediate`, `/api/export/sarif`, `/api/export/markdown`, `/api/ai/status`, and `/api/health`.
- `web/src/App.jsx` & `web/src/styles.css` — React 19 + Vite 7 workbench with intake tabs (Local Folder, GitHub Repo, Website Security Scan), `0–100` Security Posture Score, TLS/surface telemetry strip, OWASP/NIST badges, 3-step attack-flow explainers, SARIF 2.1.0 & Markdown audit export buttons, category-grouped collapsible accordions, 4-gate validation badges, and human approval gate.
- `tests/` & `scripts/` — 31 unit/security tests, 60-case benchmark (`scripts/run_benchmark.py`), and 5-repo OSS + DeepSeek telemetry + 20-pattern secret masking evaluator (`scripts/run_oss_eval.py`).

## Run

```bash
npm --prefix web install
npm run build
npm run dev
```

CLI, SARIF 2.1.0 Export, Tests, and Benchmarks:

```bash
python3 -m aicodeshield ./examples/demo-project --format sarif --output report.sarif.json
python3 -m unittest discover -s tests -v
python3 scripts/run_benchmark.py
python3 scripts/run_oss_eval.py
```
