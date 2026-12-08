import io
import ipaddress
import os
import re
import socket
import ssl
import subprocess
import time
import zipfile
from datetime import datetime, timezone
from pathlib import PurePosixPath
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, urlopen

from .compliance import compute_posture_score, enrich_finding
from .scanner import (
    LOCKFILE_NAMES,
    MAX_FILE_BYTES,
    MAX_LOCKFILE_BYTES,
    SKIP_DIRECTORIES,
    SOURCE_SUFFIXES,
    redact_line_secrets,
)


MAX_ARCHIVE_BYTES = 15 * 1024 * 1024
MAX_EXTRACTED_BYTES = 25 * 1024 * 1024
MAX_REPO_FILES = 1000
MAX_WEB_RESPONSE_BYTES = 512 * 1024
NETWORK_TIMEOUT_SECONDS = 10

GITHUB_URL_PATTERN = re.compile(
    r"^https://github\.com/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})(?:/(?:tree|commit)/([A-Za-z0-9_./-]{1,120}))?/?$"
)
INLINE_DOM_SINK_PATTERN = re.compile(r"(?:\.\s*(?:innerHTML|outerHTML)\s*=|\bdocument\.write\s*\(|\beval\s*\()")
ADMIN_SENSITIVE_PATH_PATTERN = re.compile(
    r"(?i)(?:/(?:wp-admin|wp-login\.php|administrator|admin(?:/|-|_|\b)|phpmyadmin|pma|cpanel|webmail|plesk|"
    r"swagger(?:-ui)?|api-docs|graphql|graphiql|actuator|debug|console|server-status|elmah\.axd|"
    r"\.env|\.git(?:/config)?|config\.php|backup\.zip|db\.sql)\b)"
)
VERSION_BANNER_PATTERN = re.compile(r"(?i)\b(?:apache|nginx|iis|litespeed|php|openssl|express|aspnet|jetty|tomcat|gunicorn|werkzeug|uvicorn)[/ ]\d")
META_GENERATOR_PATTERN = re.compile(r'(?i)<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']{1,120})["\']')
INSECURE_FORM_ACTION_PATTERN = re.compile(r'(?i)<form[^>]+action=["\'](http://[^"\']+)["\']')
POST_FORM_PATTERN = re.compile(r'(?is)<form\b[^>]*method=["\']post["\'][^>]*>(.*?)</form>')
FILE_INPUT_PATTERN = re.compile(r'(?i)<input\b[^>]*type=["\']file["\'][^>]*>')
MIXED_CONTENT_PATTERN = re.compile(r'(?i)<(?:script|iframe|link|object)\b[^>]+(?:src|href)=["\'](http://[^"\']+)["\']')
SOURCEMAP_PATTERN = re.compile(r"(?i)(?:sourceMappingURL=\S+\.map\b|['\"][^'\"]+\.js\.map['\"])")


def normalize_website_url(raw_url: str) -> str:
    """Allow bare domain inputs like 'taylanhomes.com' by normalizing to 'https://taylanhomes.com'."""
    if not isinstance(raw_url, str):
        raise ValueError("Provide a valid website domain or HTTPS URL.")
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("Provide a valid website domain or HTTPS URL.")
    if "://" not in cleaned and not cleaned.startswith("//"):
        cleaned = "https://" + cleaned
    return cleaned


def _is_forbidden_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_safe_public_url(url: str, allowed_hosts: set[str] | None = None) -> tuple[str, list[str]]:
    """Validate URL syntax, enforce HTTPS, optional host allowlist, and block SSRF private/loopback IPs."""
    if not isinstance(url, str) or len(url.strip()) > 500:
        raise ValueError("Invalid URL length or type.")
    parsed = urlsplit(url.strip())
    if parsed.scheme != "https":
        raise ValueError("Only HTTPS URLs are permitted for external security checks.")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in URLs are not permitted.")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname or hostname in {"localhost", "localhost.localdomain"}:
        raise ValueError("Localhost and internal hostnames are blocked (SSRF protection).")

    if allowed_hosts is not None:
        normalized_allowed = {h.strip().lower() for h in allowed_hosts if h.strip()}
        if hostname not in normalized_allowed:
            raise ValueError(f"Host '{hostname}' is not in the authorized target allowlist.")

    try:
        addr_info = socket.getaddrinfo(hostname, parsed.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve hostname '{hostname}'.") from exc

    resolved_ips = []
    for entry in addr_info:
        ip_str = entry[4][0]
        if _is_forbidden_ip(ip_str):
            raise ValueError(f"Blocked SSRF attempt: '{hostname}' resolved to restricted address {ip_str}.")
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise ValueError(f"No public IP addresses resolved for '{hostname}'.")
    return hostname, resolved_ips


def _read_bounded_bytes(response, max_bytes: int) -> bytes:
    chunks = []
    total = 0
    while True:
        chunk = response.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"Remote response exceeded maximum size limit ({max_bytes} bytes).")
        chunks.append(chunk)
    return b"".join(chunks)


def extract_safe_zip_entries(archive_bytes: bytes) -> list[dict]:
    """Safely extract text source files from a ZIP archive in memory with Zip-Slip and bomb protection."""
    if len(archive_bytes) > MAX_ARCHIVE_BYTES:
        raise ValueError("Archive exceeds maximum allowed size (15 MiB).")
    files = []
    total_extracted = 0
    supported_suffixes = SOURCE_SUFFIXES | {".json", ".txt"}

    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as zf:
            for info in zf.infolist():
                raw_name = info.filename
                if "\\" in raw_name or raw_name.startswith("/"):
                    raise ValueError(f"Unsafe archive entry path rejected: {raw_name}")
                norm = PurePosixPath(raw_name)
                if norm.is_absolute() or ".." in norm.parts or not norm.parts:
                    raise ValueError(f"Archive path traversal (Zip-Slip) rejected: {raw_name}")

                # Reject symlinks (POSIX S_IFLNK = 0o120000)
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    continue
                if info.is_dir():
                    continue

                # Strip top-level GitHub archive wrapper directory (<repo>-<sha>/)
                rel_parts = norm.parts[1:] if len(norm.parts) > 1 else norm.parts
                rel_path = PurePosixPath(*rel_parts)
                if any(part in SKIP_DIRECTORIES for part in rel_path.parts):
                    continue
                if rel_path.suffix.lower() not in supported_suffixes:
                    continue

                file_limit = MAX_LOCKFILE_BYTES if rel_path.name in LOCKFILE_NAMES else MAX_FILE_BYTES
                if info.file_size > file_limit:
                    continue
                total_extracted += info.file_size
                if total_extracted > MAX_EXTRACTED_BYTES:
                    raise ValueError("Extracted archive contents exceed maximum uncompressed budget (25 MiB).")
                if len(files) >= MAX_REPO_FILES:
                    break

                raw_content = zf.read(info)
                if len(raw_content) > file_limit:
                    continue
                try:
                    text = raw_content.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                files.append({"path": rel_path.as_posix(), "content": text})
    except zipfile.BadZipFile as exc:
        raise ValueError("Downloaded archive is not a valid ZIP file.") from exc

    return files


def _local_github_token() -> str | None:
    env_tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if env_tok:
        return env_tok
    try:
        proc = subprocess.run(
            ["git", "credential", "fill"],
            input="protocol=https\nhost=github.com\n\n",
            text=True,
            capture_output=True,
            timeout=3,
            check=False,
        )
        for line in proc.stdout.splitlines():
            if line.startswith("password="):
                return line.split("=", 1)[1].strip() or None
    except OSError:
        return None
    return None


def fetch_github_repository(repo_url: str) -> tuple[str, list[dict], dict]:
    """Download a GitHub repository archive safely without executing any code or scripts."""
    if not isinstance(repo_url, str):
        raise ValueError("GitHub repository URL must be a string.")
    cleaned = repo_url.strip()
    if cleaned.startswith("github.com/"):
        cleaned = "https://" + cleaned
    elif re.fullmatch(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", cleaned):
        cleaned = "https://github.com/" + cleaned
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    match = GITHUB_URL_PATTERN.fullmatch(cleaned)
    if not match:
        raise ValueError("Provide a valid HTTPS GitHub repository URL (https://github.com/<owner>/<repo>).")

    owner, repo, ref = match.group(1), match.group(2), match.group(3) or "HEAD"
    validate_safe_public_url("https://github.com", allowed_hosts={"github.com"})
    validate_safe_public_url("https://codeload.github.com", allowed_hosts={"codeload.github.com"})

    archive_url = f"https://codeload.github.com/{owner}/{repo}/zip/{ref}"
    started = time.perf_counter()
    req = Request(
        archive_url,
        headers={"User-Agent": "AICodeShield-Capstone/0.2 (Read-Only Academic Security Scanner)"},
        method="GET",
    )
    archive_bytes = None
    try:
        with urlopen(req, timeout=NETWORK_TIMEOUT_SECONDS) as response:
            final_host = (urlsplit(response.geturl()).hostname or "").lower()
            if final_host not in {"codeload.github.com", "github.com"}:
                raise ValueError("Unexpected redirect host during GitHub archive fetch.")
            archive_bytes = _read_bounded_bytes(response, MAX_ARCHIVE_BYTES)
    except HTTPError as exc:
        status = exc.code
        exc.close()
        if status == 404:
            token = _local_github_token()
            if token:
                validate_safe_public_url("https://api.github.com", allowed_hosts={"api.github.com"})
                api_ref = "" if ref == "HEAD" else f"/{ref}"
                api_url = f"https://api.github.com/repos/{owner}/{repo}/zipball{api_ref}"
                api_req = Request(
                    api_url,
                    headers={
                        "User-Agent": "AICodeShield-Capstone/0.2",
                        "Authorization": f"Bearer {token}",
                        "Accept": "application/vnd.github+json",
                    },
                    method="GET",
                )
                try:
                    with urlopen(api_req, timeout=NETWORK_TIMEOUT_SECONDS) as api_resp:
                        final_host = (urlsplit(api_resp.geturl()).hostname or "").lower()
                        if final_host not in {"codeload.github.com", "api.github.com", "github.com"}:
                            raise ValueError("Unexpected redirect host during GitHub archive fetch.")
                        archive_bytes = _read_bounded_bytes(api_resp, MAX_ARCHIVE_BYTES)
                except HTTPError as api_exc:
                    api_exc.close()
                    raise ValueError(f"GitHub repository '{owner}/{repo}' (ref '{ref}') was not found or access was denied.") from None
            else:
                raise ValueError(f"GitHub repository '{owner}/{repo}' (ref '{ref}') was not found or is private.") from None
        else:
            raise RuntimeError(f"GitHub archive server returned HTTP {status}.") from None
    except (URLError, TimeoutError, OSError) as exc:
        raise RuntimeError("Could not download GitHub archive within timeout bounds.") from exc

    files = extract_safe_zip_entries(archive_bytes)
    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    metadata = {
        "intake_mode": "github_repository_archive",
        "repository": f"{owner}/{repo}",
        "ref": ref,
        "archive_bytes": len(archive_bytes),
        "files_extracted": len(files),
        "fetch_duration_ms": elapsed_ms,
        "safety_controls": [
            "https_only",
            "host_allowlist(github.com,codeload.github.com)",
            "ssrf_private_ip_block",
            "zip_slip_traversal_check",
            "symlink_rejection",
            "max_archive_15mib",
            "no_script_execution",
        ],
    }
    return f"{owner}/{repo}", files, metadata


def _inspect_tls_certificate(hostname: str, port: int = 443) -> dict:
    """Read-only TLS handshake inspection for protocol version, cipher suite, and certificate expiration."""
    info = {"tls_version": None, "cipher": None, "days_remaining": None, "issuer": None, "error": None}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                info["tls_version"] = ssock.version()
                cipher = ssock.cipher()
                if cipher:
                    info["cipher"] = cipher[0]
                cert = ssock.getpeercert() or {}
                not_after = cert.get("notAfter")
                if isinstance(not_after, str):
                    exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    info["days_remaining"] = (exp_dt - datetime.now(timezone.utc)).days
    except Exception as exc:
        info["error"] = str(exc)[:160]
    return info


def _fetch_optional_well_known(base_origin: str, path: str, allowed_hosts: set[str]) -> tuple[int | None, str]:
    url = urljoin(base_origin.rstrip("/") + "/", path.lstrip("/"))
    req = Request(
        url,
        headers={"User-Agent": "AICodeShield-SecurityAuditor/0.3 (Read-Only Surface Audit)"},
        method="GET",
    )
    try:
        with urlopen(req, timeout=5) as resp:
            final_host = (urlsplit(resp.geturl()).hostname or "").lower()
            if final_host and final_host in allowed_hosts:
                data = _read_bounded_bytes(resp, 64 * 1024).decode("utf-8", errors="replace")
                return getattr(resp, "status", 200), data
    except HTTPError as exc:
        code = exc.code
        exc.close()
        return code, ""
    except (URLError, TimeoutError, OSError, ValueError):
        return None, ""
    return None, ""


def inspect_website_passive(target_url: str, authorized: bool = False, allowed_hosts: list[str] | None = None) -> dict:
    """Perform non-destructive, read-only multi-surface website security assessment on an authorized target."""
    if authorized is not True:
        raise ValueError("Explicit authorization confirmation is required before inspecting a website URL.")
    normalized_url = normalize_website_url(target_url)

    parsed = urlsplit(normalized_url)
    host = (parsed.hostname or "").strip().lower()
    effective_allowlist = {h.strip().lower() for h in allowed_hosts if h.strip()} if allowed_hosts else ({host} if host else set())
    if host.startswith("www."):
        effective_allowlist.add(host[4:])
    elif host:
        effective_allowlist.add(f"www.{host}")

    validated_host, resolved_ips = validate_safe_public_url(normalized_url, allowed_hosts=effective_allowlist)

    started = time.perf_counter()
    tls_info = _inspect_tls_certificate(validated_host, parsed.port or 443)

    req = Request(
        normalized_url,
        headers={
            "User-Agent": "AICodeShield-SecurityAuditor/0.3 (Non-Destructive Security Assessment)",
            "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
        },
        method="GET",
    )
    try:
        with urlopen(req, timeout=NETWORK_TIMEOUT_SECONDS) as response:
            final_url = response.geturl()
            final_host = (urlsplit(final_url).hostname or "").lower()
            validate_safe_public_url(final_url, allowed_hosts=effective_allowlist | {final_host})
            status_code = getattr(response, "status", 200)
            raw_headers = dict(response.headers.items())
            set_cookies = response.headers.get_all("Set-Cookie") or []
            body_bytes = _read_bounded_bytes(response, MAX_WEB_RESPONSE_BYTES)
    except HTTPError as exc:
        final_url = normalized_url
        final_host = validated_host
        status_code = exc.code
        raw_headers = dict(exc.headers.items()) if exc.headers else {}
        set_cookies = exc.headers.get_all("Set-Cookie") if exc.headers else []
        body_bytes = b""
        exc.close()
    except (URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"Website security inspection could not reach '{validated_host}' or timed out.") from exc

    origin_base = f"https://{final_host}"
    allowed_set = effective_allowlist | {final_host}
    robots_status, robots_text = _fetch_optional_well_known(origin_base, "/robots.txt", allowed_set)
    sec_status, sec_text = _fetch_optional_well_known(origin_base, "/.well-known/security.txt", allowed_set)
    security_txt_found = (sec_status == 200 and "contact:" in sec_text.lower())

    body_text = body_bytes.decode("utf-8", errors="replace")
    raw_findings = evaluate_passive_web_response(
        normalized_url,
        raw_headers,
        set_cookies,
        body_text,
        extended_surface=True,
        tls_info=tls_info,
        robots_text=robots_text if robots_status == 200 else "",
        security_txt_found=security_txt_found,
    )
    findings = [enrich_finding(f) for f in raw_findings]
    duration_ms = round((time.perf_counter() - started) * 1000, 2)

    return {
        "scanner_version": "0.3.0",
        "project": validated_host,
        "intake_mode": "website_security_audit",
        "files_scanned": 3,
        "scan_duration_ms": duration_ms,
        "posture": compute_posture_score(findings, []),
        "findings": findings,
        "dependencies": [],
        "dependency_check_status": "not_applicable_for_website_audit",
        "passive_inspection": {
            "mode": "non_destructive_multi_surface_audit",
            "authorized_by_user": True,
            "target_url": normalized_url,
            "final_url": final_url,
            "validated_host": validated_host,
            "resolved_public_ips": resolved_ips,
            "http_status": status_code,
            "tls": tls_info,
            "robots_txt_checked": robots_status == 200,
            "security_txt_present": security_txt_found,
            "active_payloads_sent": 0,
        },
    }


def evaluate_passive_web_response(
    target_url: str,
    headers: dict[str, str],
    set_cookies: list[str] | None = None,
    body_text: str = "",
    *,
    extended_surface: bool = False,
    tls_info: dict | None = None,
    robots_text: str = "",
    security_txt_found: bool | None = None,
) -> list[dict]:
    """Deterministic evaluation of HTTP security headers, TLS, admin exposure, CORS, forms, cookies, and DOM sinks."""
    lower_headers = {k.lower(): v for k, v in headers.items()}
    findings = []

    if "content-security-policy" not in lower_headers:
        findings.append({
            "rule_id": "WEB001",
            "cwe": "CWE-693",
            "title": "Missing Content-Security-Policy (CSP) header",
            "severity": "medium",
            "confidence": "high",
            "file": target_url,
            "line": 1,
            "evidence": "HTTP response headers lack Content-Security-Policy",
            "remediation": "Configure a restrictive Content-Security-Policy header (e.g. default-src 'self'; object-src 'none'; frame-ancestors 'none') to mitigate XSS and framing attacks.",
        })

    if lower_headers.get("x-content-type-options", "").strip().lower() != "nosniff":
        findings.append({
            "rule_id": "WEB002",
            "cwe": "CWE-693",
            "title": "Missing X-Content-Type-Options: nosniff header",
            "severity": "low",
            "confidence": "high",
            "file": target_url,
            "line": 1,
            "evidence": f"X-Content-Type-Options: {lower_headers.get('x-content-type-options', '<absent>')}",
            "remediation": "Add 'X-Content-Type-Options: nosniff' to prevent browser MIME-sniffing attacks.",
        })

    if target_url.startswith("https://") and "strict-transport-security" not in lower_headers:
        findings.append({
            "rule_id": "WEB003",
            "cwe": "CWE-319",
            "title": "Missing Strict-Transport-Security (HSTS) header",
            "severity": "medium",
            "confidence": "high",
            "file": target_url,
            "line": 1,
            "evidence": "HTTPS response lacks Strict-Transport-Security header",
            "remediation": "Return 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' on all HTTPS responses.",
        })

    rate_headers = ("ratelimit-limit", "x-ratelimit-limit", "x-rate-limit-limit", "retry-after")
    if not any(h in lower_headers for h in rate_headers):
        findings.append({
            "rule_id": "WEB004",
            "cwe": "CWE-770",
            "title": "Informational: Rate-limiting headers not advertised in passive response",
            "severity": "info",
            "confidence": "low",
            "file": target_url,
            "line": 1,
            "evidence": "Response headers omit RateLimit-Limit / X-RateLimit-Limit (informational observation only; does not prove absence of server or WAF rate limiting)",
            "remediation": "Confirm rate-limiting enforcement in application middleware or reverse-proxy/WAF configuration; absence of public headers alone is not proof of a vulnerability.",
        })

    for cookie in set_cookies or []:
        cookie_lower = cookie.lower()
        cookie_name = cookie.split("=", 1)[0].strip() or "cookie"
        missing_flags = [
            flag for flag in ("httponly", "secure", "samesite")
            if flag not in cookie_lower
        ]
        if missing_flags:
            findings.append({
                "rule_id": "WEB005",
                "cwe": "CWE-614",
                "title": f"Cookie '{cookie_name}' missing security flags ({', '.join(missing_flags)})",
                "severity": "medium",
                "confidence": "high",
                "file": target_url,
                "line": 1,
                "evidence": f"Set-Cookie: {cookie_name}=[REDACTED]; missing {', '.join(missing_flags)}",
                "remediation": "Set HttpOnly, Secure, and SameSite=Lax (or Strict) on session and authentication cookies.",
            })

    for line_no, line in enumerate(body_text.splitlines()[:800], start=1):
        if INLINE_DOM_SINK_PATTERN.search(line):
            findings.append({
                "rule_id": "WEB006",
                "cwe": "CWE-79",
                "title": "Inline DOM XSS sink detected in HTML response",
                "severity": "high",
                "confidence": "medium",
                "file": target_url,
                "line": line_no,
                "evidence": redact_line_secrets(line.strip())[:200],
                "remediation": "Avoid inline innerHTML/document.write/eval in page scripts; use textContent or sanitized templates.",
            })
            break

    if not extended_surface:
        return findings

    # --- EXTENDED 14-POINT MULTI-SURFACE WEBSITE PROTECTION AUDIT (WEB007–WEB014) ---

    # WEB007: TLS Protocol & Certificate Expiration Hygiene
    if isinstance(tls_info, dict):
        tls_ver = tls_info.get("tls_version") or ""
        days_rem = tls_info.get("days_remaining")
        if tls_ver in {"TLSv1", "TLSv1.1", "SSLv3"}:
            findings.append({
                "rule_id": "WEB007",
                "cwe": "CWE-326",
                "title": f"Deprecated TLS protocol negotiated ({tls_ver})",
                "severity": "high",
                "confidence": "high",
                "file": target_url,
                "line": 1,
                "evidence": f"TLS handshake negotiated legacy protocol {tls_ver} (cipher: {tls_info.get('cipher')})",
                "remediation": "Disable TLS 1.0/1.1 on the web server or CDN and enforce TLS 1.2+ (prefer TLS 1.3).",
            })
        elif isinstance(days_rem, int) and days_rem < 14:
            findings.append({
                "rule_id": "WEB007",
                "cwe": "CWE-298",
                "title": f"TLS certificate expiring soon ({days_rem} days remaining)",
                "severity": "medium",
                "confidence": "high",
                "file": target_url,
                "line": 1,
                "evidence": f"TLS certificate expires in {days_rem} days (protocol: {tls_ver})",
                "remediation": "Renew the TLS certificate immediately and enable automated ACME/Let's Encrypt renewal.",
            })

    # WEB008: Server / Framework / CMS Version Fingerprinting Disclosure (What to hide!)
    leaked_banners = []
    for hdr_name in ("server", "x-powered-By", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        val = lower_headers.get(hdr_name.lower())
        if val and (VERSION_BANNER_PATTERN.search(val) or hdr_name.lower() != "server"):
            if f"{hdr_name}: {val}" not in leaked_banners:
                leaked_banners.append(f"{hdr_name}: {val}")
    gen_match = META_GENERATOR_PATTERN.search(body_text[:15000])
    if gen_match:
        leaked_banners.append(f"<meta generator='{gen_match.group(1)[:60]}'>")
    if leaked_banners:
        findings.append({
            "rule_id": "WEB008",
            "cwe": "CWE-200",
            "title": "Server or CMS technology version disclosed in headers/HTML",
            "severity": "low",
            "confidence": "high",
            "file": target_url,
            "line": 1,
            "evidence": "; ".join(leaked_banners)[:220],
            "remediation": "Hide exact version numbers and technology headers (disable 'server_tokens' in Nginx, 'ServerTokens Prod' in Apache, 'app.disable(\"x-powered-by\")' in Express, and remove CMS generator meta tags).",
        })

    # WEB009: Admin Panel, Login, Debug, or Sensitive Path Exposure in HTML or robots.txt
    exposed_paths = []
    for m in ADMIN_SENSITIVE_PATH_PATTERN.finditer(body_text[:100000]):
        tok = m.group(0)
        if tok.lower() not in [x.lower() for x in exposed_paths]:
            exposed_paths.append(tok)
    for m in ADMIN_SENSITIVE_PATH_PATTERN.finditer(robots_text[:30000]):
        tok = f"robots.txt -> {m.group(0)}"
        if tok.lower() not in [x.lower() for x in exposed_paths]:
            exposed_paths.append(tok)
    if exposed_paths:
        findings.append({
            "rule_id": "WEB009",
            "cwe": "CWE-200",
            "title": "Admin panel, login, or sensitive management paths publicly discoverable",
            "severity": "medium",
            "confidence": "medium",
            "file": target_url,
            "line": 1,
            "evidence": f"Publicly referenced admin/sensitive paths: {', '.join(exposed_paths[:6])}",
            "remediation": "Do NOT list secret admin panels in robots.txt (attackers read robots.txt first). Move admin portals behind a VPN/IP allowlist or non-standard subdomain, enforce MFA + strict login rate limiting, and block /.env, /.git, and /swagger from public access.",
        })

    # WEB010: Permissive CORS Configuration
    acao = lower_headers.get("access-control-allow-origin", "").strip()
    acac = lower_headers.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        findings.append({
            "rule_id": "WEB010",
            "cwe": "CWE-942",
            "title": "Critical CORS misconfiguration (wildcard origin with credentials)",
            "severity": "high",
            "confidence": "high",
            "file": target_url,
            "line": 1,
            "evidence": "Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true",
            "remediation": "Never combine wildcard CORS origins with credentials; validate Origin against an explicit trusted domain allowlist.",
        })
    elif acao == "*":
        findings.append({
            "rule_id": "WEB010",
            "cwe": "CWE-942",
            "title": "Wildcard CORS policy (Access-Control-Allow-Origin: *)",
            "severity": "low",
            "confidence": "medium",
            "file": target_url,
            "line": 1,
            "evidence": "Access-Control-Allow-Origin: *",
            "remediation": "Restrict Access-Control-Allow-Origin to trusted frontend origins unless this endpoint intentionally serves public unauthenticated data.",
        })

    # WEB011: Clickjacking / UI Redressing Protection
    csp_val = lower_headers.get("content-security-policy", "").lower()
    xfo_val = lower_headers.get("x-frame-options", "").strip().upper()
    if "frame-ancestors" not in csp_val and xfo_val not in {"DENY", "SAMEORIGIN"}:
        findings.append({
            "rule_id": "WEB011",
            "cwe": "CWE-1021",
            "title": "Missing Clickjacking protection (X-Frame-Options / frame-ancestors)",
            "severity": "medium",
            "confidence": "high",
            "file": target_url,
            "line": 1,
            "evidence": f"X-Frame-Options={xfo_val or '<absent>'} and no CSP frame-ancestors directive",
            "remediation": "Set 'X-Frame-Options: DENY' (or SAMEORIGIN) and CSP \"frame-ancestors 'self'\" so attackers cannot embed admin or account pages inside invisible iframes.",
        })

    # WEB012: Referrer-Policy & Permissions-Policy Browser Hardening
    missing_privacy_hdrs = [
        h for h in ("referrer-policy", "permissions-policy") if h not in lower_headers
    ]
    if missing_privacy_hdrs:
        findings.append({
            "rule_id": "WEB012",
            "cwe": "CWE-693",
            "title": f"Missing browser privacy/feature headers ({', '.join(missing_privacy_hdrs)})",
            "severity": "low",
            "confidence": "high",
            "file": target_url,
            "line": 1,
            "evidence": f"Absent headers: {', '.join(missing_privacy_hdrs)}",
            "remediation": "Add 'Referrer-Policy: strict-origin-when-cross-origin' (prevents URL token leakage) and 'Permissions-Policy: camera=(), microphone=(), geolocation=()' to lock down unused browser APIs.",
        })

    # WEB013: Forms, File Uploads, Mixed Content & Exposed Source Maps
    surface_issues = []
    http_form = INSECURE_FORM_ACTION_PATTERN.search(body_text[:100000])
    if http_form:
        surface_issues.append(f"Form submits over cleartext HTTP ({http_form.group(1)[:60]})")
    for pm in POST_FORM_PATTERN.finditer(body_text[:100000]):
        form_inner = pm.group(1).lower()
        if not any(tok in form_inner for tok in ("csrf", "_token", "authenticity_token", "__requestverificationtoken")):
            surface_issues.append("POST <form> lacks visible anti-CSRF hidden token field")
            break
    for fm in FILE_INPUT_PATTERN.finditer(body_text[:100000]):
        if "accept=" not in fm.group(0).lower():
            surface_issues.append("File upload <input type='file'> lacks 'accept' extension restriction")
            break
    mixed = MIXED_CONTENT_PATTERN.search(body_text[:100000])
    if mixed:
        surface_issues.append(f"Mixed-content HTTP resource ({mixed.group(1)[:60]})")
    if SOURCEMAP_PATTERN.search(body_text[:100000]):
        surface_issues.append("JavaScript source map (.js.map) exposed in production HTML (reveals unminified client code)")

    if surface_issues:
        findings.append({
            "rule_id": "WEB013",
            "cwe": "CWE-352",
            "title": "Client-side form, file-upload, mixed-content, or source-map exposure",
            "severity": "medium",
            "confidence": "medium",
            "file": target_url,
            "line": 1,
            "evidence": "; ".join(surface_issues)[:240],
            "remediation": "Enforce HTTPS on all forms/scripts, include anti-CSRF tokens on state-changing POST forms, restrict file-upload MIME types & prevent server file overwrite, and omit .js.map files from production builds.",
        })

    # WEB014: RFC 9116 security.txt Disclosure Policy
    if security_txt_found is False:
        findings.append({
            "rule_id": "WEB014",
            "cwe": "CWE-1059",
            "title": "Informational: No /.well-known/security.txt disclosure policy published",
            "severity": "info",
            "confidence": "high",
            "file": f"{target_url.rstrip('/')}/.well-known/security.txt",
            "line": 1,
            "evidence": "/.well-known/security.txt returned 404 or lacked Contact directive (RFC 9116)",
            "remediation": "Publish a /.well-known/security.txt file with security contact details so researchers can report vulnerabilities responsibly.",
        })

    return findings
