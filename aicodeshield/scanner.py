import ast
import json
import re
import time
from pathlib import Path, PurePosixPath

from .compliance import compute_posture_score, enrich_finding


MAX_FILE_BYTES = 1_048_576
MAX_LOCKFILE_BYTES = 5_242_880
LOCKFILE_NAMES = {"package-lock.json", "npm-shrinkwrap.json"}
SKIP_DIRECTORIES = {".git", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache", "dist", "build"}
SOURCE_SUFFIXES = {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".html", ".htm", ".java", ".c", ".cpp", ".cc", ".h", ".hpp"}

LIFECYCLE_HOOKS = {"preinstall", "install", "postinstall", "preuninstall", "postuninstall", "prepare", "prepublish"}
SUSPICIOUS_SCRIPT_PATTERN = re.compile(
    r"(?i)(?:\b(?:curl|wget|nc|netcat|ncat|bash|sh\s+-c|zsh\s+-c|powershell|pwsh|Invoke-WebRequest|iwr|eval|base64)\b"
    r"|node\s+-e|python3?\s+-c|https?://|\b(?:os\.environ|process\.env)\b)"
)

STANDALONE_TOKEN_PATTERN = re.compile(
    r"(?:\b(?:sk-[A-Za-z0-9_-]{10,}|gh[pousr]_[A-Za-z0-9_]{12,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})\b"
    r"|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b)"
)
CONNECTION_URI_SECRET_PATTERN = re.compile(
    r"(?i)\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s'\"`]+:)([^@\s'\"`]+)(@)"
)
PEM_PRIVATE_KEY_PATTERN = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")
SECRET_ASSIGNMENT_PATTERN = re.compile(
    r"\b([A-Za-z0-9_]*(?:api[_-]?key|secret|password|passwd|token|private[_-]?key|access[_-]?key)[A-Za-z0-9_]*)\b\s*[:=]\s*(['\"])([^'\"\n]{6,})\2",
    re.IGNORECASE,
)

SQL_KEYWORD_PATTERN = re.compile(r"(?i)\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b")
USER_SOURCE_PATTERN = re.compile(
    r"\b(?:request\.(?:args|form|values|json|get_json|data)|req\.(?:query|body|params|headers)|input\s*\(|location\.(?:search|hash)|window\.location)\b"
)

RULES = [
    {
        "id": "PY001",
        "cwe": "CWE-95",
        "pattern": re.compile(r"\b(?:eval|exec)\s*\("),
        "title": "Dynamic code execution",
        "severity": "high",
        "confidence": "high",
        "remediation": "Avoid evaluating dynamically supplied text; use ast.literal_eval or explicit parsing and validation.",
        "extensions": {".py"},
    },
    {
        "id": "PY002",
        "cwe": "CWE-78",
        "pattern": re.compile(
            r"(?:\bsubprocess\.(?:run|Popen|call|check_output)\s*\([^\n]*\bshell\s*=\s*True|\bos\.(?:system|popen)\s*\()"
        ),
        "title": "Subprocess invoked with shell=True",
        "severity": "high",
        "confidence": "high",
        "remediation": "Pass an argument list with shell=False (e.g. subprocess.run(['cmd', arg], shell=False, check=True)) and validate untrusted arguments.",
        "extensions": {".py"},
    },
    {
        "id": "PY003",
        "cwe": "CWE-89",
        "pattern": re.compile(
            r"(?i)(?:\b(?:execute|executemany|raw)\s*\(\s*(?:f['\"]|['\"][^'\"]*['\"]\s*(?:\+|%|\.format\())"
            r"|\b(?:query|sql)\s*=\s*f['\"][^'\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*\{)"
        ),
        "title": "Potential SQL injection via dynamic query formatting",
        "severity": "high",
        "confidence": "high",
        "remediation": "Use parameterized queries with bound placeholders (e.g. cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))) instead of string formatting.",
        "extensions": {".py"},
    },
    {
        "id": "PY004",
        "cwe": "CWE-502",
        "pattern": re.compile(r"\b(?:pickle\.loads?|yaml\.unsafe_load)\s*\("),
        "title": "Unsafe deserialization of untrusted data",
        "severity": "high",
        "confidence": "high",
        "remediation": "Avoid pickle on untrusted data; use json.loads or yaml.safe_load with schema validation.",
        "extensions": {".py"},
    },
    {
        "id": "PY005",
        "cwe": "CWE-79",
        "pattern": re.compile(r"\b(?:render_template_string|mark_safe|Markup)\s*\(\s*(?:f['\"]|[A-Za-z_]\w*\s*\+)"),
        "title": "Unescaped HTML template rendering (Cross-Site Scripting)",
        "severity": "high",
        "confidence": "medium",
        "remediation": "Render static templates with auto-escaping enabled (render_template) or escape user input via html.escape().",
        "extensions": {".py"},
    },
    {
        "id": "PY006",
        "cwe": "CWE-770",
        "pattern": re.compile(r"^\s*@(?:app|router|bp|blueprint)\.(?:route|get|post|put|delete)\b"),
        "title": "Web route handler missing rate-limiting decorator",
        "severity": "medium",
        "confidence": "medium",
        "remediation": "Add a rate-limiting decorator (e.g. @limiter.limit('60/minute')) to protect the endpoint against automated DoS bursts.",
        "extensions": {".py"},
    },
    {
        "id": "PY007",
        "cwe": "CWE-22",
        "pattern": re.compile(r"\bopen\s*\([^,]+,\s*['\"][wa]b?\+?['\"]"),
        "title": "Arbitrary file overwrite / path traversal via dynamic write path",
        "severity": "high",
        "confidence": "high",
        "remediation": "Resolve paths via Path(base_dir, os.path.basename(filename)).resolve() and verify resolved_path.is_relative_to(base_dir) before writing.",
        "extensions": {".py"},
    },
    {
        "id": "PY008",
        "cwe": "CWE-427",
        "pattern": re.compile(r"\bctypes\.(?:WinDLL|CDLL|OleDLL|PyDLL|(?:windll|cdll)\.LoadLibrary)\s*\("),
        "title": "DLL / shared-library injection via untrusted or relative library path",
        "severity": "high",
        "confidence": "high",
        "remediation": "Load native DLLs/shared objects only from verified absolute system paths with signature/hash verification; never pass user-controlled or relative paths.",
        "extensions": {".py"},
    },
    {
        "id": "PY009",
        "cwe": "CWE-306",
        "pattern": re.compile(r"\bapp\.run\s*\([^\n]*\bdebug\s*=\s*True"),
        "title": "Unprotected admin route or production debug console exposure",
        "severity": "high",
        "confidence": "high",
        "remediation": "Protect /admin routes with strict authentication & RBAC decorators (@login_required, @admin_required), hide admin paths behind VPN/IP allowlists, and set debug=False.",
        "extensions": {".py"},
    },
    {
        "id": "JS001",
        "cwe": "CWE-78",
        "pattern": re.compile(r"\b(?:child_process|childProcess)\s*\.\s*exec(?:Sync)?\s*\("),
        "title": "Node.js shell command execution",
        "severity": "high",
        "confidence": "high",
        "remediation": "Prefer execFile or spawn with a fixed executable and validated argument list (shell: false).",
        "extensions": {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"},
    },
    {
        "id": "JS002",
        "cwe": "CWE-95",
        "pattern": re.compile(r"(?:\beval\s*\(|\bnew\s+Function\s*\()"),
        "title": "Dynamic JavaScript evaluation",
        "severity": "high",
        "confidence": "high",
        "remediation": "Avoid evaluating dynamically supplied text; use JSON.parse and explicit schema validation.",
        "extensions": {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".html", ".htm"},
    },
    {
        "id": "JS003",
        "cwe": "CWE-79",
        "pattern": re.compile(r"(?:\.\s*(?:innerHTML|outerHTML)\s*=|\bdocument\.write\s*\(|\bdangerouslySetInnerHTML\b)"),
        "title": "DOM Cross-Site Scripting (XSS) sink",
        "severity": "high",
        "confidence": "medium",
        "remediation": "Assign untrusted text via textContent / innerText or sanitize HTML with DOMPurify before rendering.",
        "extensions": {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".html", ".htm"},
    },
    {
        "id": "JS004",
        "cwe": "CWE-89",
        "pattern": re.compile(
            r"(?i)\.\s*(?:query|exec|execute)\s*\(\s*(?:`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{|['\"][^'\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*['\"]\s*\+)"
        ),
        "title": "SQL injection via string concatenation or template literal",
        "severity": "high",
        "confidence": "high",
        "remediation": "Use parameterized queries with placeholder arrays (e.g. db.query('SELECT * FROM users WHERE id = ?', [id])).",
        "extensions": {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"},
    },
    {
        "id": "JS005",
        "cwe": "CWE-770",
        "pattern": re.compile(
            r"\b(?:app|router)\s*\.\s*(?:get|post|put|delete)\s*\(\s*['\"][^'\"]+['\"]\s*,\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_]\w*)\s*=>"
        ),
        "title": "HTTP route handler without rate-limiting middleware",
        "severity": "medium",
        "confidence": "low",
        "remediation": "Attach rate-limiting middleware (e.g. express-rate-limit) to public or authentication/search routes to mitigate DoS bursts.",
        "extensions": {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"},
    },
    {
        "id": "JS006",
        "cwe": "CWE-22",
        "pattern": re.compile(
            r"\bfs(?:\.promises)?\s*\.\s*(?:writeFile|writeFileSync|appendFile|createWriteStream)\s*\(\s*(?:`[^`]*\$\{|[^,)'\"]*\+|req\.)"
        ),
        "title": "Arbitrary file overwrite / path traversal in Node.js filesystem write",
        "severity": "high",
        "confidence": "high",
        "remediation": "Sanitize filenames with path.basename(), resolve inside a dedicated upload directory, and verify resolvedPath.startsWith(SAFE_BASE_DIR) before writing.",
        "extensions": {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"},
    },
    {
        "id": "JS007",
        "cwe": "CWE-306",
        "pattern": re.compile(
            r"\b(?:app|router)\s*\.\s*(?:get|post|put|delete|use)\s*\(\s*['\"]/admin(?:/[^'\"]*)?['\"]\s*,\s*(?:async\s*)?\(\s*req\b"
        ),
        "title": "Unauthenticated Express /admin route handler missing auth middleware",
        "severity": "high",
        "confidence": "medium",
        "remediation": "Insert authentication and admin-role authorization middleware (e.g. requireAuth, requireAdmin) before /admin route handlers and restrict admin panel IP access.",
        "extensions": {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"},
    },
    {
        "id": "JAVA001",
        "cwe": "CWE-22",
        "pattern": re.compile(
            r"(?:\bnew\s+(?:FileOutputStream|FileWriter|RandomAccessFile)\s*\(\s*(?![\"'])[^)]+"
            r"|\bFiles\.write(?:String)?\s*\(\s*Paths\.get\s*\(\s*(?![\"'])[^)]+"
            r"|\.transferTo\s*\(\s*new\s+File\s*\(\s*(?![\"'])[^)]+)"
        ),
        "title": "Java arbitrary file overwrite / path traversal via unvalidated file path",
        "severity": "high",
        "confidence": "high",
        "remediation": "Normalize target path with baseDir.resolve(fileName).normalize() and enforce if (!target.startsWith(baseDir)) throw new SecurityException() before writing files.",
        "extensions": {".java"},
    },
    {
        "id": "JAVA002",
        "cwe": "CWE-89",
        "pattern": re.compile(
            r"(?i)\.\s*(?:executeQuery|executeUpdate|execute|prepareStatement)\s*\(\s*\"[^\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"]*\"\s*\+"
        ),
        "title": "Java SQL injection via string concatenation in JDBC query",
        "severity": "high",
        "confidence": "high",
        "remediation": "Use PreparedStatement with '?' parameter placeholders (stmt.setString(1, value)) instead of string concatenation.",
        "extensions": {".java"},
    },
    {
        "id": "JAVA003",
        "cwe": "CWE-78",
        "pattern": re.compile(r"(?:\bRuntime\.getRuntime\(\)\.exec\s*\(|\bnew\s+ProcessBuilder\s*\([^)]*\+)"),
        "title": "Java OS command execution via Runtime.exec / ProcessBuilder",
        "severity": "high",
        "confidence": "high",
        "remediation": "Pass a fixed executable and validated argument array to ProcessBuilder without invoking a shell interpreter.",
        "extensions": {".java"},
    },
    {
        "id": "JAVA004",
        "cwe": "CWE-502",
        "pattern": re.compile(r"\b(?:ObjectInputStream|XMLDecoder)\b[^;]*\.readObject\s*\(|\.readObject\s*\(\s*\)"),
        "title": "Java unsafe deserialization (ObjectInputStream / XMLDecoder)",
        "severity": "high",
        "confidence": "medium",
        "remediation": "Avoid Java native ObjectInputStream on untrusted streams; use JSON/Protobuf or enforce a strict ObjectInputFilter allowlist.",
        "extensions": {".java"},
    },
    {
        "id": "JAVA005",
        "cwe": "CWE-427",
        "pattern": re.compile(r"\b(?:System|Runtime\.getRuntime\(\))\.(?:load|loadLibrary)\s*\(\s*(?:(?![\"'])[A-Za-z_]|[\"'](?![/\\]|[A-Za-z]:\\\\))"),
        "title": "Java native DLL / JNI library injection via untrusted search path",
        "severity": "high",
        "confidence": "high",
        "remediation": "Load JNI native libraries exclusively via System.load() with a canonical, root-owned absolute path and verify library cryptographic checksums.",
        "extensions": {".java"},
    },
    {
        "id": "JAVA006",
        "cwe": "CWE-306",
        "pattern": re.compile(r"@(?:GetMapping|PostMapping|PutMapping|DeleteMapping|RequestMapping)\s*\(\s*(?:value\s*=\s*)?\"/admin(?:/[^\"]*)?\""),
        "title": "Spring /admin endpoint declared without method-level @PreAuthorize/@Secured guard",
        "severity": "medium",
        "confidence": "medium",
        "remediation": "Annotate /admin controllers with @PreAuthorize(\"hasRole('ADMIN')\") and restrict external network exposure of management endpoints.",
        "extensions": {".java"},
    },
    {
        "id": "CPP001",
        "cwe": "CWE-427",
        "pattern": re.compile(r"\b(?:LoadLibraryA|LoadLibraryW|LoadLibrary|LoadLibraryExA|LoadLibraryExW|dlopen)\s*\(\s*(?:(?![\"'])[A-Za-z_]|[\"'](?![/\\]|[A-Za-z]:\\\\))"),
        "title": "Native C/C++ DLL injection risk (unqualified or dynamic LoadLibrary/dlopen)",
        "severity": "high",
        "confidence": "high",
        "remediation": "Pass a fully qualified absolute path to LoadLibraryExW with LOAD_LIBRARY_SEARCH_SYSTEM32 (or verified absolute path in dlopen) to prevent DLL search-order hijacking.",
        "extensions": {".c", ".cpp", ".cc", ".h", ".hpp"},
    },
    {
        "id": "SEC001",
        "cwe": "CWE-798",
        "pattern": SECRET_ASSIGNMENT_PATTERN,
        "title": "Possible hard-coded secret",
        "severity": "high",
        "confidence": "medium",
        "remediation": "Remove the value, rotate it if real, and load secrets from a protected environment variable (os.environ / process.env) or secret manager.",
    },
    {
        "id": "SEC002",
        "cwe": "CWE-798",
        "pattern": CONNECTION_URI_SECRET_PATTERN,
        "title": "Hard-coded credentials in database or service connection URI",
        "severity": "high",
        "confidence": "high",
        "remediation": "Remove embedded passwords from connection URIs and inject credentials at runtime from environment variables or a secret vault.",
    },
    {
        "id": "SEC003",
        "cwe": "CWE-321",
        "pattern": PEM_PRIVATE_KEY_PATTERN,
        "title": "Embedded private key material (PEM header)",
        "severity": "high",
        "confidence": "high",
        "remediation": "Remove private key material from source control, revoke/rotate the key pair, and mount keys via secure runtime secrets.",
    },
]

RULE_BY_ID = {rule["id"]: rule for rule in RULES}

XFILE_RULE_META = {
    "sql_sink": {
        "rule_id": "XFILE001",
        "cwe": "CWE-89",
        "title": "Cross-file SQL injection via imported database sink helper",
        "severity": "high",
        "confidence": "high",
        "remediation": "Refactor the imported helper to accept parameterized SQL statements and bound parameter tuples/arrays rather than raw formatted query strings.",
    },
    "cmd_sink": {
        "rule_id": "XFILE002",
        "cwe": "CWE-78",
        "title": "Cross-file command/code execution via imported helper",
        "severity": "high",
        "confidence": "high",
        "remediation": "Avoid forwarding dynamic user input across modules into shell/eval helpers; use argument lists with shell=False or strict allowlists.",
    },
    "xss_sink": {
        "rule_id": "XFILE003",
        "cwe": "CWE-79",
        "title": "Cross-file Cross-Site Scripting (XSS) via imported rendering helper",
        "severity": "high",
        "confidence": "high",
        "remediation": "Escape untrusted input before passing it across modules or replace innerHTML/render_template_string in the helper with textContent/auto-escaped templates.",
    },
}


def mask_secret_value(raw_value: str) -> str:
    if not isinstance(raw_value, str) or not raw_value:
        return "[REDACTED]"
    if raw_value.startswith(("sk-", "ghp_", "gho_", "ghs_", "AKIA", "xox", "AIza")):
        prefix = raw_value[:3] if raw_value.startswith("sk-") else raw_value[:4]
        return f"{prefix}****[REDACTED]"
    return "[REDACTED]"


def redact_line_secrets(line: str) -> str:
    redacted = SECRET_ASSIGNMENT_PATTERN.sub(lambda m: f"{m.group(1)} = '[REDACTED]'", line)
    redacted = CONNECTION_URI_SECRET_PATTERN.sub(r"\1[REDACTED]\3", redacted)
    redacted = STANDALONE_TOKEN_PATTERN.sub("[REDACTED]", redacted)
    redacted = PEM_PRIVATE_KEY_PATTERN.sub("[REDACTED_PRIVATE_KEY_HEADER]", redacted)
    return redacted


def _snippet_for_node(lines: list[str], node: ast.AST) -> str:
    start = getattr(node, "lineno", 1)
    end = getattr(node, "end_lineno", start) or start
    start = max(1, start)
    end = min(len(lines), max(start, min(end, start + 3)))
    joined = " ".join(l.strip() for l in lines[start - 1 : end] if l.strip())
    return redact_line_secrets(joined)[:240]


def _call_name(func_node) -> str:
    if isinstance(func_node, ast.Name):
        return func_node.id
    if isinstance(func_node, ast.Attribute):
        parts = []
        curr = func_node
        while isinstance(curr, ast.Attribute):
            parts.append(curr.attr)
            curr = curr.value
        if isinstance(curr, ast.Name):
            parts.append(curr.id)
        return ".".join(reversed(parts))
    return ""


def _is_dynamic_expr(expr_node: ast.AST, tainted_vars: dict[str, tuple[int, str]] | None = None) -> tuple[bool, str | None]:
    """Return (is_dynamic_or_tainted, taint_origin_note)."""
    if isinstance(expr_node, ast.JoinedStr):
        return True, None
    if isinstance(expr_node, ast.BinOp) and isinstance(expr_node.op, (ast.Add, ast.Mod)):
        if not (isinstance(expr_node.left, ast.Constant) and isinstance(expr_node.right, ast.Constant)):
            return True, None
    if isinstance(expr_node, ast.Call):
        if isinstance(expr_node.func, ast.Attribute) and expr_node.func.attr == "format":
            return True, None
        cname = _call_name(expr_node.func)
        if any(src in cname for src in ("request.args", "request.form", "request.values", "request.json", "input")):
            return True, f"user input call ({cname})"
    if tainted_vars and isinstance(expr_node, ast.Name) and expr_node.id in tainted_vars:
        origin_line, origin_kind = tainted_vars[expr_node.id]
        return True, f"tainted variable '{expr_node.id}' assigned at line {origin_line} ({origin_kind})"
    if tainted_vars:
        for child in ast.walk(expr_node):
            if isinstance(child, ast.Name) and child.id in tainted_vars:
                origin_line, origin_kind = tainted_vars[child.id]
                return True, f"derived from tainted '{child.id}' (line {origin_line})"
    return False, None


def _expr_contains_sql_keyword(expr_node: ast.AST, lines: list[str]) -> bool:
    for node in ast.walk(expr_node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if SQL_KEYWORD_PATTERN.search(node.value):
                return True
    lineno = getattr(expr_node, "lineno", 0)
    if 1 <= lineno <= len(lines):
        if SQL_KEYWORD_PATTERN.search(lines[lineno - 1]):
            return True
    return False


class _PythonSecurityAstVisitor(ast.NodeVisitor):
    """Deterministic Python AST visitor with multi-line intra-procedural taint tracking."""

    def __init__(self, lines: list[str], relative_path: str):
        self.lines = lines
        self.relative_path = relative_path
        self.findings_by_line_rule: dict[tuple[int, str], dict] = {}
        self.file_has_rate_limiter = any(
            token in "\n".join(lines) for token in ("limiter", "rate_limit", "RateLimiter", "slowapi", "throttl")
        )
        # Stack of variable taint scopes: var_name -> (lineno, kind)
        self.scope_stack: list[dict[str, tuple[int, str]]] = [{}]

    @property
    def current_taint(self) -> dict[str, tuple[int, str]]:
        merged: dict[str, tuple[int, str]] = {}
        for scope in self.scope_stack:
            merged.update(scope)
        return merged

    def _mark_tainted(self, name: str, lineno: int, kind: str):
        self.scope_stack[-1][name] = (lineno, kind)

    def _add(self, node: ast.AST, rule_id: str, taint_trace: str | None = None, custom_rule: dict | None = None):
        lineno = getattr(node, "lineno", 0)
        if lineno < 1 or lineno > len(self.lines):
            return
        key = (lineno, rule_id)
        if key in self.findings_by_line_rule:
            return
        rule = custom_rule or RULE_BY_ID[rule_id]
        evidence = _snippet_for_node(self.lines, node)
        item = {
            "rule_id": rule["id"],
            "cwe": rule.get("cwe", "CWE-unknown"),
            "title": rule["title"],
            "severity": rule["severity"],
            "confidence": rule["confidence"],
            "line": lineno,
            "evidence": evidence,
            "remediation": rule["remediation"],
            "analysis_mode": "ast_taint" if taint_trace else "ast",
        }
        if taint_trace:
            item["taint_trace"] = taint_trace
        self.findings_by_line_rule[key] = item

    def _visit_func(self, node):
        self.scope_stack.append({})
        self._check_route_rate_limit(node)
        for stmt in node.body:
            self.visit(stmt)
        self.scope_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef):
        self._visit_func(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self._visit_func(node)

    def visit_Assign(self, node: ast.Assign):
        lineno = getattr(node, "lineno", 0)
        tainted_map = self.current_taint
        is_dyn, origin = _is_dynamic_expr(node.value, tainted_map)
        has_sql = _expr_contains_sql_keyword(node.value, self.lines)
        val_text = _snippet_for_node(self.lines, node.value)

        for target in node.targets:
            if isinstance(target, ast.Name):
                var_name = target.id
                if is_dyn and has_sql:
                    self._mark_tainted(var_name, lineno, "dynamic_sql")
                elif USER_SOURCE_PATTERN.search(val_text):
                    self._mark_tainted(var_name, lineno, "user_input")
                elif is_dyn:
                    self._mark_tainted(var_name, lineno, origin or "dynamic_string")

        # Also flag immediate dynamic SQL assignment if no execute call follows in small snippets
        if is_dyn and has_sql:
            # Store potential SQL assignment; if executed later, execute line gets taint trace too
            if not any(isinstance(t, ast.Name) for t in node.targets):
                self._add(node, "PY003")

        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign):
        lineno = getattr(node, "lineno", 0)
        if isinstance(node.target, ast.Name):
            tainted_map = self.current_taint
            is_dyn, _ = _is_dynamic_expr(node.value, tainted_map)
            if is_dyn or isinstance(node.value, ast.Name):
                prev_kind = tainted_map.get(node.target.id, (lineno, "dynamic_string"))[1]
                kind = "dynamic_sql" if (_expr_contains_sql_keyword(node.value, self.lines) or prev_kind == "dynamic_sql") else "dynamic_string"
                self._mark_tainted(node.target.id, lineno, kind)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        lineno = getattr(node, "lineno", 0)
        func_name = _call_name(node.func)
        tainted_map = self.current_taint

        if func_name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            trace = None
            if node.args:
                _, origin = _is_dynamic_expr(node.args[0], tainted_map)
                if origin:
                    trace = f"{self.relative_path}:{origin} -> {func_name}() at line {lineno}"
            self._add(node, "PY001", taint_trace=trace)

        elif func_name in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output"}:
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    trace = None
                    if node.args:
                        _, origin = _is_dynamic_expr(node.args[0], tainted_map)
                        if origin:
                            trace = f"{self.relative_path}:{origin} -> {func_name}(shell=True) at line {lineno}"
                    self._add(node, "PY002", taint_trace=trace)

        elif func_name in {"os.system", "os.popen"}:
            trace = None
            if node.args:
                _, origin = _is_dynamic_expr(node.args[0], tainted_map)
                if origin:
                    trace = f"{self.relative_path}:{origin} -> {func_name}() at line {lineno}"
            self._add(node, "PY002", taint_trace=trace)

        elif func_name.endswith((".execute", ".executemany", ".raw")) and node.args:
            first_arg = node.args[0]
            is_dyn, origin = _is_dynamic_expr(first_arg, tainted_map)
            if is_dyn:
                trace = None
                if origin:
                    trace = f"{self.relative_path}:{origin} -> {func_name}() at line {lineno}"
                self._add(node, "PY003", taint_trace=trace)

        elif func_name in {"pickle.loads", "pickle.load", "yaml.unsafe_load"}:
            self._add(node, "PY004")

        elif func_name == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader" and "Safe" in ast.unparse(kw.value)
                for kw in node.keywords
                if kw.value is not None
            )
            if not has_safe_loader:
                self._add(node, "PY004")

        elif func_name.endswith(("render_template_string", "mark_safe", "Markup")) and node.args:
            first_arg = node.args[0]
            if not isinstance(first_arg, ast.Constant):
                _, origin = _is_dynamic_expr(first_arg, tainted_map)
                trace = f"{self.relative_path}:{origin} -> {func_name}() at line {lineno}" if origin else None
                self._add(node, "PY005", taint_trace=trace)

        elif func_name == "open" and len(node.args) >= 2:
            mode_arg = node.args[1]
            if isinstance(mode_arg, ast.Constant) and isinstance(mode_arg.value, str) and any(m in mode_arg.value for m in ("w", "a", "+")):
                is_dyn, origin = _is_dynamic_expr(node.args[0], tainted_map)
                if is_dyn:
                    trace = f"{self.relative_path}:{origin} -> open(mode='{mode_arg.value}') at line {lineno}" if origin else None
                    self._add(node, "PY007", taint_trace=trace)

        elif func_name.endswith((".write_text", ".write_bytes")) and isinstance(node.func, ast.Attribute):
            is_dyn, origin = _is_dynamic_expr(node.func.value, tainted_map)
            if is_dyn:
                self._add(node, "PY007", taint_trace=origin)

        elif func_name in {
            "ctypes.WinDLL",
            "ctypes.CDLL",
            "ctypes.OleDLL",
            "ctypes.PyDLL",
            "ctypes.windll.LoadLibrary",
            "ctypes.cdll.LoadLibrary",
            "WinDLL",
            "CDLL",
        } and node.args:
            first_arg = node.args[0]
            is_abs_const = (
                isinstance(first_arg, ast.Constant)
                and isinstance(first_arg.value, str)
                and (first_arg.value.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", first_arg.value))
            )
            if not is_abs_const:
                _, origin = _is_dynamic_expr(first_arg, tainted_map)
                trace = f"{self.relative_path}:{origin} -> {func_name}() at line {lineno}" if origin else None
                self._add(node, "PY008", taint_trace=trace)

        elif func_name.endswith(".run") and any(
            kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in node.keywords
        ):
            self._add(node, "PY009")

        self.generic_visit(node)

    def _check_route_rate_limit(self, node):
        if not node.decorator_list:
            return
        decorator_texts = [ast.unparse(dec) for dec in node.decorator_list]
        is_route = any(
            re.search(r"\b(?:app|router|bp|blueprint)\.(?:route|get|post|put|delete)\b", dec)
            for dec in decorator_texts
        )
        has_limiter_decorator = any(
            re.search(r"(?i)\b(?:limit|limiter|rate_limit|throttle)\b", dec)
            for dec in decorator_texts
        )
        if is_route and not has_limiter_decorator and not self.file_has_rate_limiter:
            self._add(node, "PY006")

        is_admin_route = any(
            re.search(r"\b(?:app|router|bp|blueprint)\.(?:route|get|post|put|delete)\s*\(\s*['\"]/admin(?:/|['\"])", dec)
            for dec in decorator_texts
        )
        has_auth_decorator = any(
            re.search(r"(?i)\b(?:login_required|admin_required|jwt_required|auth|roles_required|permission_required)\b", dec)
            for dec in decorator_texts
        )
        if is_admin_route and not has_auth_decorator:
            self._add(node, "PY009")


def _extract_python_sink_wrappers(relative_path: str, content: str) -> dict[tuple[str, str], dict]:
    """Pass 1 (Python): Index exported helper functions that forward a parameter into a dangerous sink."""
    wrappers: dict[tuple[str, str], dict] = {}
    try:
        tree = ast.parse(content, filename=relative_path)
    except SyntaxError:
        return wrappers

    mod_stem = PurePosixPath(relative_path).stem
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        param_names = [arg.arg for arg in node.args.args]
        if not param_names:
            continue
        for sub in ast.walk(node):
            if not isinstance(sub, ast.Call):
                continue
            cname = _call_name(sub.func)
            sink_type = None
            if cname.endswith((".execute", ".executemany", ".raw")) and sub.args:
                sink_type = "sql_sink"
            elif cname in {"os.system", "os.popen", "eval", "exec"} and sub.args:
                sink_type = "cmd_sink"
            elif cname in {"subprocess.run", "subprocess.Popen", "subprocess.call"} and sub.args:
                if any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in sub.keywords):
                    sink_type = "cmd_sink"
            elif cname.endswith(("render_template_string", "mark_safe", "Markup")) and sub.args:
                sink_type = "xss_sink"

            if sink_type and sub.args:
                for p_idx, p_name in enumerate(param_names):
                    if any(isinstance(n, ast.Name) and n.id == p_name for n in ast.walk(sub.args[0])):
                        wrappers[(mod_stem, node.name)] = {
                            "sink_type": sink_type,
                            "param_index": p_idx,
                            "param_name": p_name,
                            "def_file": relative_path,
                            "def_line": getattr(sub, "lineno", node.lineno),
                            "func_name": node.name,
                        }
                        break
    return wrappers


def _extract_js_sink_wrappers(relative_path: str, content: str) -> dict[tuple[str, str], dict]:
    """Pass 1 (JS/TS): Index exported helper functions wrapping innerHTML, db.query, or child_process.exec."""
    wrappers: dict[tuple[str, str], dict] = {}
    mod_stem = PurePosixPath(relative_path).stem
    fn_pattern = re.compile(
        r"(?:export\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{([^}]{1,500})\}",
        re.MULTILINE | re.DOTALL,
    )
    for match in fn_pattern.finditer(content):
        fn_name = match.group(1)
        params = [p.strip().split("=")[0].strip() for p in match.group(2).split(",") if p.strip()]
        body = match.group(3)
        def_line = content[: match.start()].count("\n") + 1
        for p_idx, p_name in enumerate(params):
            if not re.match(r"^[A-Za-z_$][\w$]*$", p_name):
                continue
            if re.search(rf"\.\s*(?:innerHTML|outerHTML)\s*=\s*[^;]*\b{re.escape(p_name)}\b", body):
                wrappers[(mod_stem, fn_name)] = {
                    "sink_type": "xss_sink",
                    "param_index": p_idx,
                    "param_name": p_name,
                    "def_file": relative_path,
                    "def_line": def_line,
                    "func_name": fn_name,
                }
                break
            if re.search(rf"\.\s*(?:query|execute)\s*\(\s*[^)]*\b{re.escape(p_name)}\b", body):
                wrappers[(mod_stem, fn_name)] = {
                    "sink_type": "sql_sink",
                    "param_index": p_idx,
                    "param_name": p_name,
                    "def_file": relative_path,
                    "def_line": def_line,
                    "func_name": fn_name,
                }
                break
            if re.search(rf"\bexec(?:Sync)?\s*\(\s*[^)]*\b{re.escape(p_name)}\b", body):
                wrappers[(mod_stem, fn_name)] = {
                    "sink_type": "cmd_sink",
                    "param_index": p_idx,
                    "param_name": p_name,
                    "def_file": relative_path,
                    "def_line": def_line,
                    "func_name": fn_name,
                }
                break
    return wrappers


def _cross_file_python_findings(relative_path: str, content: str, py_wrappers: dict[tuple[str, str], dict]) -> list[dict]:
    """Pass 2 (Python): Flag callers passing dynamic/tainted arguments into imported sink wrappers."""
    findings = []
    if not py_wrappers:
        return findings
    try:
        tree = ast.parse(content, filename=relative_path)
    except SyntaxError:
        return findings

    lines = content.splitlines()
    imported_funcs: dict[str, dict] = {}
    imported_modules: dict[str, str] = {}

    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module:
            mod_stem = node.module.split(".")[-1]
            for alias in node.names:
                key = (mod_stem, alias.name)
                if key in py_wrappers and py_wrappers[key]["def_file"] != relative_path:
                    imported_funcs[alias.asname or alias.name] = py_wrappers[key]
        elif isinstance(node, ast.Import):
            for alias in node.names:
                mod_stem = alias.name.split(".")[-1]
                imported_modules[alias.asname or alias.name] = mod_stem

    if not imported_funcs and not imported_modules:
        return findings

    # Build simple module-level & function-level taint lookup
    tainted_vars: dict[str, tuple[int, str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            is_dyn, _ = _is_dynamic_expr(node.value, tainted_vars)
            val_txt = _snippet_for_node(lines, node.value)
            if is_dyn or USER_SOURCE_PATTERN.search(val_txt):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        tainted_vars[target.id] = (getattr(node, "lineno", 1), "dynamic_input")

    seen_lines: set[tuple[int, str]] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        cname = _call_name(node.func)
        wrapper = imported_funcs.get(cname)
        if wrapper is None and "." in cname:
            mod_alias, fn_name = cname.split(".", 1)
            mod_stem = imported_modules.get(mod_alias)
            if mod_stem:
                cand = py_wrappers.get((mod_stem, fn_name))
                if cand and cand["def_file"] != relative_path:
                    wrapper = cand
        if wrapper is None:
            continue

        p_idx = wrapper["param_index"]
        if p_idx >= len(node.args):
            continue
        arg_node = node.args[p_idx]
        is_dyn, origin = _is_dynamic_expr(arg_node, tainted_vars)
        if not is_dyn:
            continue

        meta = XFILE_RULE_META[wrapper["sink_type"]]
        lineno = getattr(node, "lineno", 1)
        if (lineno, meta["rule_id"]) in seen_lines:
            continue
        seen_lines.add((lineno, meta["rule_id"]))
        trace = (
            f"{relative_path}:{lineno} ({cname}) -> {wrapper['def_file']}:{wrapper['def_line']} "
            f"(param '{wrapper['param_name']}' reaches {wrapper['sink_type']})"
        )
        if origin:
            trace = f"{origin} | " + trace
        findings.append({
            "rule_id": meta["rule_id"],
            "cwe": meta["cwe"],
            "title": meta["title"],
            "severity": meta["severity"],
            "confidence": meta["confidence"],
            "file": relative_path,
            "line": lineno,
            "evidence": _snippet_for_node(lines, node),
            "remediation": meta["remediation"],
            "taint_trace": trace,
            "related_location": {"file": wrapper["def_file"], "line": wrapper["def_line"]},
        })
    return findings


def _cross_file_js_findings(relative_path: str, content: str, js_wrappers: dict[tuple[str, str], dict]) -> list[dict]:
    """Pass 2 (JS/TS): Flag callers importing JS sink wrappers and passing dynamic/tainted expressions."""
    findings = []
    if not js_wrappers:
        return findings

    lines = content.splitlines()
    imported_funcs: dict[str, dict] = {}

    # Match: const { fn } = require('./helper')  OR  import { fn } from './helper'
    imp_pat = re.compile(
        r"(?:const|let|var)\s*\{\s*([^}]+)\s*\}\s*=\s*require\(\s*['\"]([^'\"]+)['\"]\s*\)"
        r"|import\s*\{\s*([^}]+)\s*\}\s*from\s*['\"]([^'\"]+)['\"]"
    )
    for m in imp_pat.finditer(content):
        names_raw = m.group(1) or m.group(3) or ""
        mod_path = m.group(2) or m.group(4) or ""
        mod_stem = PurePosixPath(mod_path).stem
        for part in names_raw.split(","):
            fn_name = part.strip().split(" as ")[0].strip()
            local_name = part.strip().split(" as ")[-1].strip()
            key = (mod_stem, fn_name)
            if key in js_wrappers and js_wrappers[key]["def_file"] != relative_path:
                imported_funcs[local_name] = js_wrappers[key]

    if not imported_funcs:
        return findings

    # Track tainted JS vars in caller
    tainted_vars: dict[str, int] = {}
    assign_pat = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(.+)")
    for lineno, line in enumerate(lines, start=1):
        am = assign_pat.search(line)
        if am:
            rhs = am.group(2)
            if "${" in rhs or "+" in rhs or USER_SOURCE_PATTERN.search(rhs):
                tainted_vars[am.group(1)] = lineno

    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith(("//", "/*", "*")):
            continue
        for local_name, wrapper in imported_funcs.items():
            call_m = re.search(rf"\b{re.escape(local_name)}\s*\(([^)]+)\)", line)
            if not call_m:
                continue
            args = [a.strip() for a in call_m.group(1).split(",")]
            if wrapper["param_index"] >= len(args):
                continue
            arg_expr = args[wrapper["param_index"]]
            is_tainted = (
                "${" in arg_expr
                or "+" in arg_expr
                or bool(USER_SOURCE_PATTERN.search(arg_expr))
                or any(re.search(rf"\b{re.escape(v)}\b", arg_expr) for v in tainted_vars)
            )
            if not is_tainted:
                continue
            meta = XFILE_RULE_META[wrapper["sink_type"]]
            findings.append({
                "rule_id": meta["rule_id"],
                "cwe": meta["cwe"],
                "title": meta["title"],
                "severity": meta["severity"],
                "confidence": meta["confidence"],
                "file": relative_path,
                "line": lineno,
                "evidence": redact_line_secrets(stripped)[:240],
                "remediation": meta["remediation"],
                "taint_trace": (
                    f"{relative_path}:{lineno} ({local_name}) -> {wrapper['def_file']}:{wrapper['def_line']} "
                    f"(param '{wrapper['param_name']}' reaches {wrapper['sink_type']})"
                ),
                "related_location": {"file": wrapper["def_file"], "line": wrapper["def_line"]},
            })
    return findings


def _iter_project_files(root: Path):
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRECTORIES for part in path.relative_to(root).parts):
            continue
        if path.is_file() and path.suffix.lower() in SOURCE_SUFFIXES | {".json", ".txt"}:
            try:
                max_bytes = MAX_LOCKFILE_BYTES if path.name in LOCKFILE_NAMES else MAX_FILE_BYTES
                if path.stat().st_size <= max_bytes:
                    yield path
            except OSError:
                continue


def _is_comment_line(extension: str, stripped_line: str) -> bool:
    if extension == ".py":
        return stripped_line.startswith("#")
    if extension in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".c", ".cpp", ".cc", ".h", ".hpp"}:
        return stripped_line.startswith(("//", "/*", "*"))
    return False


def _source_findings(relative_path: str, content: str):
    extension = Path(relative_path).suffix.lower()
    lines = content.splitlines()
    emitted_keys: set[tuple[int, str]] = set()
    ast_parsed_cleanly = False

    if extension == ".py":
        try:
            tree = ast.parse(content, filename=relative_path)
            visitor = _PythonSecurityAstVisitor(lines, relative_path)
            visitor.visit(tree)
            ast_parsed_cleanly = True
            for (lineno, rule_id), item in sorted(visitor.findings_by_line_rule.items()):
                emitted_keys.add((lineno, rule_id))
                out = {
                    "rule_id": item["rule_id"],
                    "cwe": item["cwe"],
                    "title": item["title"],
                    "severity": item["severity"],
                    "confidence": item["confidence"],
                    "file": relative_path,
                    "line": item["line"],
                    "evidence": item["evidence"],
                    "remediation": item["remediation"],
                }
                if "taint_trace" in item:
                    out["taint_trace"] = item["taint_trace"]
                yield out
        except SyntaxError:
            ast_parsed_cleanly = False

    is_js = extension in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}
    js_file_has_rate_limit = is_js and any(
        token in content for token in ("rateLimit", "express-rate-limit", "rateLimiter", "slowDown")
    )
    js_cp_aliases = set(
        re.findall(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*['\"](?:node:)?child_process['\"]\s*\)", content)
    ) if is_js else set()

    # Multi-line JS variable taint tracking (SQLi & DOM XSS across multiple lines)
    js_tainted_sql: dict[str, int] = {}
    js_tainted_user: dict[str, int] = {}
    if is_js:
        js_assign_pat = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(.+)")
        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or _is_comment_line(extension, stripped):
                continue
            am = js_assign_pat.search(raw_line)
            if am:
                vname, rhs = am.group(1), am.group(2)
                if SQL_KEYWORD_PATTERN.search(rhs) and ("${" in rhs or "+" in rhs):
                    js_tainted_sql[vname] = idx
                elif USER_SOURCE_PATTERN.search(rhs) or (
                    ("+" in rhs or "${" in rhs) and any(re.search(rf"\b{re.escape(tv)}\b", rhs) for tv in js_tainted_user)
                ):
                    js_tainted_user[vname] = idx

    for line_number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or _is_comment_line(extension, stripped):
            continue

        # Multi-line JS tainted sink checks (e.g. db.query(sqlVar) or el.innerHTML = taintedHtml)
        if is_js and js_tainted_sql and (line_number, "JS004") not in emitted_keys:
            q_match = re.search(r"\.\s*(?:query|exec|execute)\s*\(\s*([A-Za-z_$][\w$]*)\s*[,)]", line)
            if q_match and q_match.group(1) in js_tainted_sql:
                vname = q_match.group(1)
                origin_line = js_tainted_sql[vname]
                rule = RULE_BY_ID["JS004"]
                emitted_keys.add((line_number, "JS004"))
                yield {
                    "rule_id": "JS004",
                    "cwe": rule["cwe"],
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "confidence": "high",
                    "file": relative_path,
                    "line": line_number,
                    "evidence": redact_line_secrets(stripped)[:240],
                    "remediation": rule["remediation"],
                    "taint_trace": f"{relative_path}: tainted SQL variable '{vname}' assigned at line {origin_line} -> query() at line {line_number}",
                }

        # Multi-line JS call window (up to 3 lines) for multiline db.query(\n `SELECT ... ${id}`\n)
        if is_js and (line_number, "JS004") not in emitted_keys and re.search(r"\.\s*(?:query|exec|execute)\s*\(\s*$", stripped):
            window = " ".join(l.strip() for l in lines[line_number - 1 : min(len(lines), line_number + 3)])
            if RULE_BY_ID["JS004"]["pattern"].search(window):
                rule = RULE_BY_ID["JS004"]
                emitted_keys.add((line_number, "JS004"))
                yield {
                    "rule_id": "JS004",
                    "cwe": rule["cwe"],
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "confidence": "high",
                    "file": relative_path,
                    "line": line_number,
                    "evidence": redact_line_secrets(window)[:240],
                    "remediation": rule["remediation"],
                    "taint_trace": f"{relative_path}: multi-line SQL query call spanning lines {line_number}-{min(len(lines), line_number + 2)}",
                }

        for rule in RULES:
            if extension not in rule.get("extensions", SOURCE_SUFFIXES):
                continue
            rule_id = rule["id"]
            if ast_parsed_cleanly and rule_id in {"PY001", "PY002", "PY003", "PY004", "PY005", "PY006", "PY007", "PY008", "PY009"}:
                continue
            if rule_id == "JAVA006" and any(tok in content for tok in ("@PreAuthorize", "@Secured", "@RolesAllowed")):
                continue
            if rule_id == "JS005" and js_file_has_rate_limit:
                continue
            if (line_number, rule_id) in emitted_keys:
                continue
            matched = bool(rule["pattern"].search(line))
            if not matched and rule_id == "JS001" and js_cp_aliases:
                alias_pat = r"\b(?:" + "|".join(re.escape(a) for a in js_cp_aliases) + r")\s*\.\s*exec(?:Sync)?\s*\("
                matched = bool(re.search(alias_pat, line))
            if matched:
                if rule_id == "SEC001":
                    secret_match = rule["pattern"].search(line)
                    evidence = f"{secret_match.group(1)} = '[REDACTED]'"
                else:
                    evidence = redact_line_secrets(stripped)
                emitted_keys.add((line_number, rule_id))
                out = {
                    "rule_id": rule_id,
                    "cwe": rule.get("cwe", "CWE-unknown"),
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "confidence": rule["confidence"],
                    "file": relative_path,
                    "line": line_number,
                    "evidence": evidence[:240],
                    "remediation": rule["remediation"],
                }
                if rule_id == "JS003" and js_tainted_user:
                    for vname, origin_line in js_tainted_user.items():
                        if re.search(rf"\b{re.escape(vname)}\b", line):
                            out["taint_trace"] = f"{relative_path}: tainted input '{vname}' assigned at line {origin_line} -> DOM sink at line {line_number}"
                            break
                yield out


def _lifecycle_script_findings(relative_path: str, content: str):
    if Path(relative_path).name != "package.json":
        return
    try:
        manifest = json.loads(content)
    except json.JSONDecodeError:
        return
    scripts = manifest.get("scripts")
    if not isinstance(scripts, dict):
        return
    lines = content.splitlines()
    for hook_name, command in scripts.items():
        if hook_name not in LIFECYCLE_HOOKS or not isinstance(command, str):
            continue
        line_number = next(
            (idx for idx, raw in enumerate(lines, start=1) if f'"{hook_name}"' in raw),
            1,
        )
        safe_cmd = redact_line_secrets(command.strip())[:180]
        if SUSPICIOUS_SCRIPT_PATTERN.search(command):
            yield {
                "rule_id": "PKG001",
                "cwe": "CWE-506",
                "title": f"Suspicious npm lifecycle script ({hook_name})",
                "severity": "high",
                "confidence": "high",
                "file": relative_path,
                "line": line_number,
                "evidence": f'"{hook_name}": "{safe_cmd}"',
                "remediation": "Inspect and remove network or shell execution commands from package lifecycle hooks; install packages with --ignore-scripts in untrusted environments.",
            }
        else:
            yield {
                "rule_id": "PKG002",
                "cwe": "CWE-829",
                "title": f"Package lifecycle hook declared ({hook_name})",
                "severity": "low",
                "confidence": "medium",
                "file": relative_path,
                "line": line_number,
                "evidence": f'"{hook_name}": "{safe_cmd}"',
                "remediation": "Verify that the lifecycle build hook only runs trusted local build tools.",
            }


def _inventory_dependencies(path: Path, content: str):
    packages = []
    if path.name == "requirements.txt":
        for line in content.splitlines():
            candidate = line.strip()
            if not candidate or candidate.startswith(("#", "-")):
                continue
            name = re.split(r"\s*(?:===|==|~=|!=|<=|>=|<|>|;|\[)\s*", candidate, maxsplit=1)[0].strip()
            if name:
                packages.append({"name": name, "declared_version": candidate[len(name):].strip() or None})
    elif path.name == "package.json":
        try:
            manifest = json.loads(content)
        except json.JSONDecodeError:
            return packages
        for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            entries = manifest.get(section, {})
            if isinstance(entries, dict):
                packages.extend({"name": name, "declared_version": version, "section": section}
                                for name, version in entries.items())
    elif path.name in LOCKFILE_NAMES:
        try:
            lockfile = json.loads(content)
        except json.JSONDecodeError:
            return packages
        locked_packages = lockfile.get("packages")
        if isinstance(locked_packages, dict):
            for package_path, details in locked_packages.items():
                if not package_path or not package_path.startswith("node_modules/") or not isinstance(details, dict):
                    continue
                package_parts = package_path.split("node_modules/")[-1].split("/")
                inferred_name = "/".join(package_parts[:2]) if package_parts[0].startswith("@") and len(package_parts) > 1 else package_parts[0]
                name = details.get("name") or inferred_name
                version = details.get("version")
                if isinstance(name, str) and isinstance(version, str):
                    packages.append({"name": name, "declared_version": version, "section": "lockfile"})
        else:
            def add_legacy_dependencies(entries):
                if not isinstance(entries, dict):
                    return
                for name, details in entries.items():
                    if not isinstance(details, dict):
                        continue
                    version = details.get("version")
                    if isinstance(version, str):
                        packages.append({"name": name, "declared_version": version, "section": "lockfile"})
                    add_legacy_dependencies(details.get("dependencies"))

            add_legacy_dependencies(lockfile.get("dependencies"))
    return packages


def _run_two_pass_analysis(project_name: str, loaded_files: list[tuple[str, str]], started: float) -> dict:
    findings = []
    dependencies = []
    py_wrappers: dict[tuple[str, str], dict] = {}
    js_wrappers: dict[tuple[str, str], dict] = {}

    # Pass 1: Single-file AST/static/script findings + Cross-file sink wrapper indexing
    for relative_path, content in loaded_files:
        suffix = Path(relative_path).suffix.lower()
        name = Path(relative_path).name
        if suffix in SOURCE_SUFFIXES:
            findings.extend(_source_findings(relative_path, content))
            if suffix == ".py":
                py_wrappers.update(_extract_python_sink_wrappers(relative_path, content))
            elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
                js_wrappers.update(_extract_js_sink_wrappers(relative_path, content))
        if name == "package.json":
            findings.extend(_lifecycle_script_findings(relative_path, content))
        if name in {"requirements.txt", "package.json"} | LOCKFILE_NAMES:
            for dependency in _inventory_dependencies(Path(name), content):
                dependency["manifest"] = relative_path
                dependencies.append(dependency)

    # Pass 2: Cross-file taint propagation across imported helper modules
    if len(loaded_files) > 1:
        for relative_path, content in loaded_files:
            suffix = Path(relative_path).suffix.lower()
            if suffix == ".py" and py_wrappers:
                findings.extend(_cross_file_python_findings(relative_path, content, py_wrappers))
            elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"} and js_wrappers:
                findings.extend(_cross_file_js_findings(relative_path, content, js_wrappers))

    duration_ms = round((time.perf_counter() - started) * 1000, 2)
    return _report(project_name, len(loaded_files), findings, _prefer_npm_lock_versions(dependencies), duration_ms)


def scan_project(project: Path):
    started = time.perf_counter()
    root = project.resolve()
    loaded_files: list[tuple[str, str]] = []
    for path in _iter_project_files(root):
        try:
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        loaded_files.append((path.relative_to(root).as_posix(), content))
    return _run_two_pass_analysis(root.name, loaded_files, started)


def scan_sources(project_name: str, files: list[dict]):
    started = time.perf_counter()
    loaded_files: list[tuple[str, str]] = []
    for item in files:
        relative_path = item.get("path")
        content = item.get("content")
        if not isinstance(relative_path, str) or not isinstance(content, str):
            continue
        normalized = PurePosixPath(relative_path)
        if normalized.is_absolute() or ".." in normalized.parts or not normalized.parts:
            continue
        if any(part in SKIP_DIRECTORIES for part in normalized.parts):
            continue
        file_limit = MAX_LOCKFILE_BYTES if normalized.name in LOCKFILE_NAMES else MAX_FILE_BYTES
        if len(content.encode("utf-8")) > file_limit:
            continue
        if normalized.suffix.lower() not in SOURCE_SUFFIXES | {".json", ".txt"}:
            continue
        loaded_files.append((normalized.as_posix(), content))
    return _run_two_pass_analysis(project_name, loaded_files, started)


def _prefer_npm_lock_versions(dependencies):
    locked_names_by_directory = {}
    for dependency in dependencies:
        manifest = dependency.get("manifest", "")
        if Path(manifest).name in LOCKFILE_NAMES:
            directory = str(PurePosixPath(manifest).parent)
            locked_names_by_directory.setdefault(directory, set()).add(dependency.get("name", "").casefold())
    if not locked_names_by_directory:
        return dependencies
    return [
        dependency for dependency in dependencies
        if not (
            Path(dependency.get("manifest", "")).name == "package.json"
            and dependency.get("name", "").casefold() in locked_names_by_directory.get(
                str(PurePosixPath(dependency.get("manifest", "")).parent), set()
            )
        )
    ]


def _report(project_name: str, files_scanned: int, findings: list, dependencies: list, scan_duration_ms: float = 0.0):
    enriched_findings = [enrich_finding(f) for f in findings]
    return {
        "scanner_version": "0.3.0",
        "project": project_name,
        "files_scanned": files_scanned,
        "scan_duration_ms": scan_duration_ms,
        "posture": compute_posture_score(enriched_findings, dependencies),
        "findings": enriched_findings,
        "dependencies": dependencies,
        "dependency_check_status": "inventory_only; online checks were not requested",
    }
