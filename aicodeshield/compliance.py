from datetime import datetime, timezone
from pathlib import PurePosixPath


RULE_ENRICHMENT = {
    "PY001": {
        "owasp": "A03:2021 Injection",
        "nist_ssdf": "PW.5.1",
        "why_dangerous": "Passing untrusted input to eval() or exec() lets an attacker run arbitrary Python code on the server with the application's full privileges.",
        "attack_flow": [
            "1. Entry: Attacker supplies crafted Python expression via request parameter or input.",
            "2. Sink: Application invokes eval()/exec() directly on the unvalidated string.",
            "3. Impact: Arbitrary remote code execution (RCE), data theft, or full host compromise.",
        ],
    },
    "PY002": {
        "owasp": "A03:2021 Injection",
        "nist_ssdf": "PW.5.1",
        "why_dangerous": "Launching a system shell (shell=True or os.system) interprets metacharacters like ';', '|', and '$()', enabling OS command injection.",
        "attack_flow": [
            "1. Entry: Untrusted filename or argument contains shell metacharacters (e.g. '; id').",
            "2. Sink: Subprocess spawns /bin/sh to interpret the concatenated command string.",
            "3. Impact: Unauthorized operating-system command execution on the host.",
        ],
    },
    "PY003": {
        "owasp": "A03:2021 Injection",
        "nist_ssdf": "PW.5.1",
        "why_dangerous": "Building SQL statements with f-strings, '+', '%', or .format() mixes user data with SQL syntax, allowing attackers to alter query logic.",
        "attack_flow": [
            "1. Entry: User controls query parameter (e.g. \"1' OR '1'='1\").",
            "2. Sink: Formatted SQL string is executed directly by cursor.execute().",
            "3. Impact: Authentication bypass, unauthorized data disclosure, or table modification.",
        ],
    },
    "PY004": {
        "owasp": "A08:2021 Software & Data Integrity",
        "nist_ssdf": "PW.5.2",
        "why_dangerous": "Deserializing untrusted payloads with pickle or unsafe YAML loaders can instantiate arbitrary Python objects and execute code during unpacking.",
        "attack_flow": [
            "1. Entry: Attacker submits crafted serialized byte stream or YAML document.",
            "2. Sink: pickle.loads() or yaml.load() reconstructs attacker-chosen callables.",
            "3. Impact: Immediate arbitrary code execution before application validation runs.",
        ],
    },
    "PY005": {
        "owasp": "A03:2021 Injection",
        "nist_ssdf": "PW.5.1",
        "why_dangerous": "Rendering unescaped variables into HTML templates allows injected <script> or event-handler markup to execute inside victims' browsers.",
        "attack_flow": [
            "1. Entry: Attacker submits HTML/JS payload (e.g. <img src=x onerror=...>) in query/form.",
            "2. Sink: render_template_string() or Markup() outputs raw unescaped HTML.",
            "3. Impact: Session hijacking, credential theft, or unauthorized browser actions (XSS).",
        ],
    },
    "PY006": {
        "owasp": "API4:2023 Unrestricted Resource Consumption",
        "nist_ssdf": "PW.1.3",
        "why_dangerous": "Public web routes without rate-limiting decorators can be flooded with automated requests, risking brute-force attacks or CPU/database exhaustion.",
        "attack_flow": [
            "1. Entry: Automated client sends high-frequency burst requests to the route.",
            "2. Sink: Endpoint executes business/database logic on every request without throttling.",
            "3. Impact: Credential stuffing risk or application-layer Denial of Service (DoS).",
        ],
    },
    "JS001": {
        "owasp": "A03:2021 Injection",
        "nist_ssdf": "PW.5.1",
        "why_dangerous": "child_process.exec() passes the command string through a system shell, allowing shell metacharacters to chain arbitrary OS commands.",
        "attack_flow": [
            "1. Entry: Attacker injects shell operators (&&, |, `) into user-supplied input.",
            "2. Sink: Node.js child_process.exec() invokes the OS shell on the string.",
            "3. Impact: Remote command execution under the Node.js process account.",
        ],
    },
    "JS002": {
        "owasp": "A03:2021 Injection",
        "nist_ssdf": "PW.5.1",
        "why_dangerous": "Evaluating dynamic strings with eval() or new Function() compiles and executes untrusted text as live JavaScript code.",
        "attack_flow": [
            "1. Entry: Untrusted expression or JSON-like payload reaches JavaScript evaluator.",
            "2. Sink: eval() or new Function() executes arbitrary statements.",
            "3. Impact: Server-side RCE (in Node.js) or DOM Cross-Site Scripting (in browser).",
        ],
    },
    "JS003": {
        "owasp": "A03:2021 Injection",
        "nist_ssdf": "PW.5.1",
        "why_dangerous": "Writing untrusted strings into innerHTML, outerHTML, or document.write() parses injected HTML tags and executes inline JavaScript handlers.",
        "attack_flow": [
            "1. Entry: User search term, comment, or URL parameter contains HTML/JS event handlers.",
            "2. Sink: Browser parses string assignment to element.innerHTML / document.write().",
            "3. Impact: Client-side JavaScript execution (DOM XSS) in the victim's session.",
        ],
    },
    "JS004": {
        "owasp": "A03:2021 Injection",
        "nist_ssdf": "PW.5.1",
        "why_dangerous": "Interpolating variables inside SQL template literals (`...${x}`) or string concatenation allows attackers to break out of SQL data context.",
        "attack_flow": [
            "1. Entry: Request query/body field supplies SQL syntax characters.",
            "2. Sink: Database driver executes the interpolated query string without bound parameters.",
            "3. Impact: Unauthorized reading, modification, or deletion of database records.",
        ],
    },
    "JS005": {
        "owasp": "API4:2023 Unrestricted Resource Consumption",
        "nist_ssdf": "PW.1.3",
        "why_dangerous": "Express route handlers lacking rate-limiting middleware are exposed to automated credential stuffing, scraping, and request flooding.",
        "attack_flow": [
            "1. Entry: Client sends unbounded concurrent HTTP requests to the Express route.",
            "2. Sink: Route callback runs without per-IP window throttling.",
            "3. Impact: Degraded API latency or service unavailability.",
        ],
    },
    "SEC001": {
        "owasp": "A07:2021 Identification & Auth Failures",
        "nist_ssdf": "PW.1.2",
        "why_dangerous": "Hardcoded API keys, tokens, or passwords in source files persist in Git history and can be extracted by anyone with repository access.",
        "attack_flow": [
            "1. Entry: Source file or commit history is cloned, shared, or leaked.",
            "2. Sink: Plaintext credential literal is embedded directly in code.",
            "3. Impact: Unauthorized third-party API usage, billing abuse, or account takeover.",
        ],
    },
    "SEC002": {
        "owasp": "A02:2021 Cryptographic Failures",
        "nist_ssdf": "PW.1.2",
        "why_dangerous": "Database or broker connection URIs containing embedded passwords expose backend infrastructure credentials in source control.",
        "attack_flow": [
            "1. Entry: Connection string in code/config is read from repository.",
            "2. Sink: Plaintext username:password@host authority segment is hardcoded.",
            "3. Impact: Direct unauthorized access to production databases or message queues.",
        ],
    },
    "SEC003": {
        "owasp": "A02:2021 Cryptographic Failures",
        "nist_ssdf": "PW.1.2",
        "why_dangerous": "Embedding PEM private keys in source files compromises cryptographic identity, TLS/SSH trust, or JWT signing integrity.",
        "attack_flow": [
            "1. Entry: Repository reader extracts -----BEGIN PRIVATE KEY----- block.",
            "2. Sink: Asymmetric private key material is stored inside application code.",
            "3. Impact: Token forgery, impersonation, or decryption of protected traffic.",
        ],
    },
    "PKG001": {
        "owasp": "A08:2021 Software & Data Integrity",
        "nist_ssdf": "PW.4.1",
        "why_dangerous": "Suspicious npm preinstall/postinstall hooks invoking curl, wget, bash, or eval execute arbitrary commands automatically during 'npm install'.",
        "attack_flow": [
            "1. Entry: Developer or CI runner executes npm install on the project.",
            "2. Sink: Package manager automatically runs the postinstall shell/network command.",
            "3. Impact: Supply-chain compromise and credential exfiltration from dev/CI machine.",
        ],
    },
    "PKG002": {
        "owasp": "A08:2021 Software & Data Integrity",
        "nist_ssdf": "PW.4.1",
        "why_dangerous": "Package lifecycle build hooks execute automatically during installation and should be audited to confirm only trusted local build tools run.",
        "attack_flow": [
            "1. Entry: Package manager triggers lifecycle script during install/prepare.",
            "2. Sink: Declared script command runs in the local build environment.",
            "3. Impact: Low risk if local tool; verify no untrusted external binary is invoked.",
        ],
    },
    "XFILE001": {
        "owasp": "A03:2021 Injection",
        "nist_ssdf": "PW.7.2",
        "why_dangerous": "Dynamic SQL built in one module is passed across file boundaries into an imported database execution helper, hiding SQL injection across files.",
        "attack_flow": [
            "1. Entry: Caller module formats untrusted input into a SQL query variable.",
            "2. Sink: Imported helper module executes the forwarded string via cursor.execute/db.query.",
            "3. Impact: Cross-module SQL injection bypassing single-file pattern checks.",
        ],
    },
    "XFILE002": {
        "owasp": "A03:2021 Injection",
        "nist_ssdf": "PW.7.2",
        "why_dangerous": "Untrusted input in a caller module flows into an imported shell/eval wrapper function in another file, enabling cross-module command execution.",
        "attack_flow": [
            "1. Entry: Caller constructs dynamic command string from external input.",
            "2. Sink: Imported wrapper module passes the parameter to os.system/subprocess/exec.",
            "3. Impact: Cross-file OS command or code execution.",
        ],
    },
    "XFILE003": {
        "owasp": "A03:2021 Injection",
        "nist_ssdf": "PW.7.2",
        "why_dangerous": "Unescaped user content in a controller/view module is passed to an imported DOM/template helper that writes directly to innerHTML or raw HTML.",
        "attack_flow": [
            "1. Entry: Caller concatenates untrusted user text into display string.",
            "2. Sink: Imported rendering helper assigns parameter to innerHTML / raw template.",
            "3. Impact: Cross-module Cross-Site Scripting (XSS) in the user's browser.",
        ],
    },
    "WEB001": {
        "owasp": "A05:2021 Security Misconfiguration",
        "nist_ssdf": "PW.1.3",
        "why_dangerous": "Without a Content-Security-Policy (CSP) header, browsers allow inline scripts and untrusted external script origins if an XSS flaw occurs.",
        "attack_flow": [
            "1. Entry: Page lacks Content-Security-Policy directive.",
            "2. Sink: Browser applies permissive default script execution policy.",
            "3. Impact: Amplifies impact of any reflected or DOM XSS vulnerability.",
        ],
    },
    "WEB002": {
        "owasp": "A05:2021 Security Misconfiguration",
        "nist_ssdf": "PW.1.3",
        "why_dangerous": "Missing 'X-Content-Type-Options: nosniff' lets browsers MIME-sniff responses and potentially execute uploaded data as active scripts.",
        "attack_flow": [
            "1. Entry: Response omits X-Content-Type-Options: nosniff.",
            "2. Sink: Browser guesses executable MIME type from payload bytes.",
            "3. Impact: MIME-confusion script execution.",
        ],
    },
    "WEB003": {
        "owasp": "A02:2021 Cryptographic Failures",
        "nist_ssdf": "PW.1.3",
        "why_dangerous": "Missing Strict-Transport-Security (HSTS) allows initial HTTP connections before redirection, exposing users to SSL-stripping attacks.",
        "attack_flow": [
            "1. Entry: User navigates to domain without cached HSTS policy.",
            "2. Sink: First request may traverse cleartext HTTP on untrusted networks.",
            "3. Impact: Potential downgrade or man-in-the-middle interception.",
        ],
    },
    "WEB004": {
        "owasp": "API4:2023 Unrestricted Resource Consumption",
        "nist_ssdf": "RV.1.1",
        "why_dangerous": "Informational observation: response headers do not advertise RateLimit-* metadata. Reverse proxies/WAFs may still enforce throttling silently.",
        "attack_flow": [
            "1. Observation: Passive single-GET response omitted RateLimit-Limit headers.",
            "2. Context: Header absence alone is NOT proof of a missing rate limiter.",
            "3. Action: Verify throttling configuration internally in server or WAF settings.",
        ],
    },
    "WEB005": {
        "owasp": "A05:2021 Security Misconfiguration",
        "nist_ssdf": "PW.1.3",
        "why_dangerous": "Cookies missing HttpOnly, Secure, or SameSite attributes are vulnerable to JavaScript theft (via XSS), cleartext transmission, or CSRF.",
        "attack_flow": [
            "1. Entry: Set-Cookie header omits HttpOnly / Secure / SameSite flags.",
            "2. Sink: Browser exposes cookie to document.cookie or cross-site requests.",
            "3. Impact: Session hijacking or Cross-Site Request Forgery.",
        ],
    },
    "WEB006": {
        "owasp": "A03:2021 Injection",
        "nist_ssdf": "PW.5.1",
        "why_dangerous": "Inline client-side scripts assigning to innerHTML, document.write, or eval can execute attacker-controlled URL fragments or query data.",
        "attack_flow": [
            "1. Entry: Victim clicks link with crafted URL query/hash.",
            "2. Sink: Inline HTML script passes untrusted value to DOM XSS sink.",
            "3. Impact: Client-side script execution in victim's browser origin.",
        ],
    },
}

TEST_PATH_TOKENS = {"tests", "test", "examples", "example", "docs", "fixtures", "fixture", "benchmarks", "demo"}


def classify_file_scope(relative_path: str) -> str:
    if not isinstance(relative_path, str) or relative_path.startswith("https://"):
        return "endpoint"
    norm = PurePosixPath(relative_path.lower())
    if any(part in TEST_PATH_TOKENS for part in norm.parts):
        return "test_or_example"
    if norm.name.startswith("test_") or norm.name.endswith(("_test.py", ".test.js", ".spec.js", ".test.ts", ".spec.ts")):
        return "test_or_example"
    return "production"


def enrich_finding(finding: dict) -> dict:
    rule_id = finding.get("rule_id", "")
    meta = RULE_ENRICHMENT.get(rule_id, {})
    finding.setdefault("owasp", meta.get("owasp", "A03:2021 Injection"))
    finding.setdefault("nist_ssdf", meta.get("nist_ssdf", "PW.7.2"))
    finding.setdefault("why_dangerous", meta.get("why_dangerous", "Pattern matches a known software security weakness requiring review."))
    finding.setdefault("attack_flow", meta.get("attack_flow", []))
    finding.setdefault("scope_context", classify_file_scope(str(finding.get("file", ""))))
    return finding


def compute_posture_score(findings: list[dict], dependencies: list[dict]) -> dict:
    """Calculate a transparent 0-100 Security Posture Score & Grade (A-F)."""
    penalty = 0.0
    for f in findings:
        sev = f.get("severity", "low")
        weight = 0.5 if f.get("scope_context") == "test_or_example" else 1.0
        if sev == "high":
            penalty += 11.0 * weight
        elif sev == "medium":
            penalty += 5.0 * weight
        elif sev == "low":
            penalty += 2.0 * weight
        # 'info' adds 0 penalty!

    advisory_count = sum(int(d.get("advisory_count") or 0) for d in dependencies)
    penalty += min(25.0, advisory_count * 2.5)

    score = max(5, round(100 - min(95.0, penalty)))
    if score >= 90:
        grade, label = "A", "Strong Posture"
    elif score >= 75:
        grade, label = "B", "Moderate Risk"
    elif score >= 55:
        grade, label = "C", "Elevated Risk"
    elif score >= 35:
        grade, label = "D", "High Risk"
    else:
        grade, label = "F", "Critical Remediation Needed"

    return {"score": score, "grade": grade, "label": label}


def build_markdown_audit_report(scan_report: dict, ai_reviews: dict | None = None) -> str:
    """Generate a compliance-ready Markdown Executive Security Audit Report."""
    project = scan_report.get("project", "Target Project")
    findings = scan_report.get("findings", [])
    deps = scan_report.get("dependencies", [])
    posture = scan_report.get("posture") or compute_posture_score(findings, deps)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    high_c = sum(1 for f in findings if f.get("severity") == "high")
    med_c = sum(1 for f in findings if f.get("severity") == "medium")
    low_c = sum(1 for f in findings if f.get("severity") in {"low", "info"})
    cve_c = sum(int(d.get("advisory_count") or 0) for d in deps)

    lines = [
        f"# AICodeShield Executive Security Audit Report — `{project}`",
        "",
        f"- **Generated:** {timestamp}",
        f"- **Scanner Engine:** AICodeShield v{scan_report.get('scanner_version', '0.3.0')} (Read-Only AST, Cross-File Taint & OSV.dev)",
        f"- **Security Posture Score:** **{posture['score']} / 100 (Grade {posture['grade']} — {posture['label']})**",
        f"- **Files Analyzed:** {scan_report.get('files_scanned', 0)} (`{scan_report.get('scan_duration_ms', 0)} ms`)",
        f"- **Findings Summary:** {len(findings)} total ({high_c} High, {med_c} Medium, {low_c} Low/Info) | **Known OSV CVEs:** {cve_c}",
        "",
        "## 1. Standards & Compliance Coverage (OWASP Top 10 / MITRE CWE / NIST SSDF)",
        "",
        "| Rule ID | CWE | OWASP Category | NIST SSDF | Severity | Location | Scope |",
        "|---|---|---|---|---|---|---|",
    ]
    for f in findings:
        lines.append(
            f"| `{f.get('rule_id')}` | `{f.get('cwe')}` | {f.get('owasp', 'N/A')} | `{f.get('nist_ssdf', 'PW.7.2')}` | "
            f"**{str(f.get('severity', '')).upper()}** | `{f.get('file')}:{f.get('line')}` | `{f.get('scope_context', 'production')}` |"
        )
    if not findings:
        lines.append("| — | — | No static findings detected | — | — | — | — |")

    lines.extend(["", "## 2. Detailed Technical Findings & Attack-Flow Analysis", ""])
    for idx, f in enumerate(findings, start=1):
        lines.append(f"### {idx}. [{str(f.get('severity', '')).upper()}] {f.get('title')} (`{f.get('file')}:{f.get('line')}`)")
        lines.append(f"- **Identifiers:** `{f.get('rule_id')}` · `{f.get('cwe')}` · {f.get('owasp', '')} · NIST `{f.get('nist_ssdf', '')}`")
        lines.append(f"- **Why It Is Dangerous:** {f.get('why_dangerous', '')}")
        if f.get("taint_trace"):
            lines.append(f"- **Taint Propagation Trace:** `{f['taint_trace']}`")
        lines.append(f"- **Redacted Source Evidence:** `{f.get('evidence')}`")
        lines.append(f"- **Recommended Fix:** {f.get('remediation')}")
        review = (ai_reviews or {}).get(str(idx - 1)) or (ai_reviews or {}).get(idx - 1)
        if isinstance(review, dict) and review.get("hardened_green"):
            pv = review.get("patch_validation", {})
            lines.append(
                f"- **4-Gate Verified Candidate Patch** (`Syntax={pv.get('syntax_valid')}`, "
                f"`ReScan={pv.get('security_rescan_passed')}`, `Regression={pv.get('regression_test_passed')}`):"
            )
            lines.append("```")
            lines.append(str(review["hardened_green"]))
            lines.append("```")
        lines.append("")

    vuln_deps = [d for d in deps if d.get("advisory_count")]
    if vuln_deps:
        lines.extend(["## 3. Supply-Chain Advisories (Google OSV.dev)", ""])
        for d in vuln_deps:
            lines.append(f"- **`{d.get('name')}@{d.get('pinned_version') or d.get('declared_version')}`** (`{d.get('manifest')}`): {d.get('advisory_count')} advisories")
            for adv in d.get("advisories", []):
                fixed = ", ".join(adv.get("fixed_versions", [])) or "consult advisory"
                lines.append(f"  - `{adv.get('id')}` ({adv.get('severity')}): {adv.get('summary')} -> **Upgrade to:** `{fixed}`")

    return "\n".join(lines) + "\n"
