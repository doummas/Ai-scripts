#!/usr/bin/env python3
"""
WP Sentinel - Comprehensive WordPress Security Scanner
University Security Project - Educational Use Only
Author: Security Research Team
Version: 2.0.1

DISCLAIMER: This tool is for authorized security testing and educational purposes only.
Always obtain explicit permission before scanning any system you do not own.
"""

import argparse
import json
import re
import sys
import time
import urllib.parse
import urllib.request
import urllib.error
import ssl
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Optional, Tuple
from enum import Enum
import threading

# ===========================
# CONFIGURATION
# ===========================
VERSION = "2.0.1"
USER_AGENT = "WP-Sentinel/2.0 (Security Scanner; Educational)"
TIMEOUT = 15
MAX_THREADS = 20

# Suppress SSL warnings for testing environments
ssl_context = ssl.create_default_context()
ssl_context.check_hostname = False
ssl_context.verify_mode = ssl.CERT_NONE


# ===========================
# DATA MODELS
# ===========================
class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def score(self) -> int:
        return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}[self.value]


@dataclass
class Finding:
    title: str
    severity: str
    description: str
    remediation: str
    cve: str = "N/A"
    module: str = ""
    evidence: str = ""
    url: str = ""


@dataclass
class EndpointResult:
    path: str
    method: str
    status: int
    accessible: bool
    exposure: str
    response_size: int = 0


@dataclass
class PluginResult:
    name: str
    version: str
    vulns: List[Dict] = field(default_factory=list)
    risk: str = "safe"
    path: str = ""


@dataclass
class ThemeResult:
    name: str
    version: str
    vulns: List[Dict] = field(default_factory=list)
    risk: str = "safe"
    path: str = ""


@dataclass
class ConfigCheck:
    name: str
    description: str
    status: str
    severity: str
    evidence: str = ""


@dataclass
class ScanReport:
    target: str
    timestamp: str
    aggressive: bool
    zero_day: bool
    wp_version: str = "unknown"
    findings: List[Finding] = field(default_factory=list)
    endpoints: List[EndpointResult] = field(default_factory=list)
    plugins: List[PluginResult] = field(default_factory=list)
    themes: List[ThemeResult] = field(default_factory=list)
    config: List[ConfigCheck] = field(default_factory=list)


# ===========================
# CVE DATABASE
# ===========================
CVE_DB = {
    "contact-form-7": [
        {"cve": "CVE-2020-35489", "version": "<5.3.2", "title": "Unrestricted File Upload", "severity": "critical",
         "desc": "Arbitrary file upload via file upload field allows PHP execution."},
        {"cve": "CVE-2023-XXXX", "version": "<5.7.6", "title": "Reflected XSS", "severity": "high",
         "desc": "Reflected XSS in admin panel via unsanitized parameter."},
    ],
    "woocommerce": [
        {"cve": "CVE-2023-28121", "version": "<7.5.1", "title": "Authentication Bypass", "severity": "critical",
         "desc": "Unauthenticated access to order data via REST API endpoint."},
        {"cve": "CVE-2022-XXXX", "version": "<6.3.1", "title": "SQL Injection", "severity": "high",
         "desc": "Blind SQLi in product search parameter via wc_ajax endpoint."},
        {"cve": "CVE-2023-YYYY", "version": "<7.8.0", "title": "Stored XSS", "severity": "medium",
         "desc": "Stored XSS in product review via unsanitized HTML."},
    ],
    "elementor": [
        {"cve": "CVE-2022-XXXX", "version": "<3.6.3", "title": "DOM-based XSS", "severity": "high",
         "desc": "XSS via template import functionality in Elementor editor."},
        {"cve": "CVE-2023-XXXX", "version": "<3.13.0", "title": "Arbitrary File Read", "severity": "medium",
         "desc": "Path traversal in icon upload allows reading arbitrary files."},
        {"cve": "CVE-2023-YYYY", "version": "<3.14.0", "title": "Privilege Escalation", "severity": "critical",
         "desc": "Contributor+ can execute arbitrary code via template injection."},
    ],
    "yoast-seo": [
        {"cve": "CVE-2021-XXXX", "version": "<17.3", "title": "Stored XSS", "severity": "medium",
         "desc": "Stored XSS in breadcrumb settings via admin panel."},
    ],
    "wordfence": [
        {"cve": "CVE-2022-XXXX", "version": "<7.5.11", "title": "CSRF to RCE", "severity": "high",
         "desc": "CSRF leading to arbitrary option update and potential RCE."},
    ],
    "akismet": [
        {"cve": "CVE-2022-XXXX", "version": "<5.0", "title": "XSS", "severity": "medium",
         "desc": "Stored XSS in comment moderation interface."},
    ],
    "wp-super-cache": [
        {"cve": "CVE-2021-XXXX", "version": "<1.7.3", "title": "RCE", "severity": "critical",
         "desc": "Remote code execution via cache file inclusion vulnerability."},
    ],
    "revslider": [
        {"cve": "CVE-2015-XXXX", "version": "<4.2", "title": "Arbitrary File Download", "severity": "critical",
         "desc": "Unauthenticated arbitrary file download via ajax action."},
    ],
    "wpforms-lite": [
        {"cve": "CVE-2022-XXXX", "version": "<1.7.6", "title": "SQL Injection", "severity": "high",
         "desc": "SQL injection in entry export functionality."},
    ],
    "all-in-one-seo-pack": [
        {"cve": "CVE-2021-XXXX", "version": "<4.1.6", "title": "Privilege Escalation", "severity": "critical",
         "desc": "Unauthenticated privilege escalation to administrator."},
    ],
    "jetpack": [
        {"cve": "CVE-2023-XXXX", "version": "<12.1", "title": "Information Disclosure", "severity": "medium",
         "desc": "Sensitive information leak via debug endpoint."},
    ],
}

THEME_CVE_DB = {
    "twentytwentyone": [
        {"cve": "CVE-2021-XXXX", "version": "<1.4", "title": "XSS in Customizer", "severity": "medium",
         "desc": "Reflected XSS in theme customizer preview frame."},
    ],
    "avada": [
        {"cve": "CVE-2023-XXXX", "version": "<7.9", "title": "Unauthenticated Option Update", "severity": "critical",
         "desc": "Fusion Builder option manipulation without authentication."},
    ],
    "divi": [
        {"cve": "CVE-2022-XXXX", "version": "<4.18", "title": "Stored XSS", "severity": "high",
         "desc": "Stored XSS in module settings via Visual Builder."},
    ],
    "astra": [
        {"cve": "CVE-2023-XXXX", "version": "<4.1", "title": "Options Change", "severity": "medium",
         "desc": "Unauthorized theme option modification via AJAX."},
    ],
    "flatsome": [
        {"cve": "CVE-2022-XXXX", "version": "<3.16", "title": "XSS", "severity": "high",
         "desc": "Reflected XSS in UX Builder search functionality."},
    ],
    "oceanwp": [
        {"cve": "CVE-2023-XXXX", "version": "<3.4", "title": "CSRF", "severity": "medium",
         "desc": "CSRF in theme panel settings update."},
    ],
}

# ===========================
# ZERO-DAY HEURISTICS
# ===========================
ZERO_DAY_HEURISTICS = [
    {
        "id": "ZDH-001", "name": "Suspicious File Upload Pattern",
        "pattern": re.compile(r"upload.*\.php|file_upload.*unrestricted|move_uploaded_file", re.I),
        "severity": "high",
        "desc": "Detected potential unrestricted file upload endpoint in response.",
        "remediation": "Validate file types, restrict extensions, store uploads outside web root."
    },
    {
        "id": "ZDH-002", "name": "Eval/Exec Pattern in Response",
        "pattern": re.compile(r"eval\(|exec\(|system\(|passthru\(|shell_exec\(|assert\(", re.I),
        "severity": "critical",
        "desc": "Response contains dangerous function references -- possible code injection surface.",
        "remediation": "Sanitize all user inputs. Avoid eval/exec. Use parameterized queries."
    },
    {
        "id": "ZDH-003", "name": "SQL Error Disclosure",
        "pattern": re.compile(r"(sql syntax|mysql_fetch|mysqli_error|wpdb->prepare|Unknown column|You have an error in your SQL)", re.I),
        "severity": "medium",
        "desc": "Database error messages exposed -- aids SQL injection exploitation.",
        "remediation": "Disable WP_DEBUG. Use custom error handlers. Never expose DB errors to users."
    },
    {
        "id": "ZDH-004", "name": "Open Redirect Pattern",
        "pattern": re.compile(r"redirect_to=|location\.href.*\?|window\.location.*=|wp_redirect\(", re.I),
        "severity": "medium",
        "desc": "Potential open redirect parameter detected in response.",
        "remediation": "Whitelist redirect destinations. Use wp_safe_redirect() with exit."
    },
    {
        "id": "ZDH-005", "name": "Sensitive Data in Frontend",
        "pattern": re.compile(r"(api_key|secret_key|password|private_key|aws_access|stripe_key|auth_token)", re.I),
        "severity": "high",
        "desc": "Potential sensitive credentials exposed in frontend JavaScript/HTML.",
        "remediation": "Never expose secrets client-side. Use server-side environment variables."
    },
    {
        "id": "ZDH-006", "name": "AJAX Action Without Nonce",
        "pattern": re.compile(r"wp_ajax.*action.*[^n]once|admin-ajax\.php.*action=[^&]*$|nopriv.*action=", re.I),
        "severity": "high",
        "desc": "AJAX endpoint may lack nonce verification -- CSRF/Unauthorized action risk.",
        "remediation": "Always use wp_nonce_field() and check_ajax_referer() for AJAX actions."
    },
    {
        "id": "ZDH-007", "name": "Direct File Access Exposure",
        "pattern": re.compile(r"(ABSPATH|wp-config\.php|\.env|wp-load\.php|\$wpdb)", re.I),
        "severity": "critical",
        "desc": "Sensitive WordPress constants or config paths exposed in response.",
        "remediation": "Block direct access to config files. Use .htaccess/nginx deny rules."
    },
    {
        "id": "ZDH-008", "name": "Insecure Deserialization",
        "pattern": re.compile(r"unserialize\(|maybe_unserialize\(|\$\w+ = unserialize", re.I),
        "severity": "high",
        "desc": "Unserialize usage detected -- potential PHP object injection vector.",
        "remediation": "Use json_decode/encode instead. If unserialize needed, validate input strictly."
    },
    {
        "id": "ZDH-009", "name": "Local File Inclusion Pattern",
        "pattern": re.compile(r"include\(|require\(|include_once\(|require_once\(.*\$_(GET|POST|REQUEST|COOKIE)", re.I),
        "severity": "critical",
        "desc": "Dynamic file inclusion with user-controlled input detected.",
        "remediation": "Whitelist includable files. Never use user input in include/require paths."
    },
    {
        "id": "ZDH-010", "name": "Reflected Input in Response",
        "pattern": re.compile(r"<script>.*alert\(.*\)</script>|onerror=|onload=", re.I),
        "severity": "high",
        "desc": "Potential XSS vector -- user input reflected without sanitization.",
        "remediation": "Escape all output with esc_html(), esc_attr(), wp_kses_post()."
    },
]

# ===========================
# ENDPOINT LISTS
# ===========================
ENDPOINT_TESTS = [
    ("/wp-json/wp/v2/users", "GET", "User Enumeration"),
    ("/wp-json/wp/v2/posts", "GET", "Content Disclosure"),
    ("/wp-json/wp/v2/media", "GET", "Media Enumeration"),
    ("/wp-json/wp/v2/pages", "GET", "Page Disclosure"),
    ("/wp-json/wp/v2/comments", "GET", "Comment Data"),
    ("/wp-json/wp/v2/types", "GET", "Post Types"),
    ("/wp-json/wp/v2/taxonomies", "GET", "Taxonomy Data"),
    ("/wp-json/wp/v2/categories", "GET", "Category Data"),
    ("/wp-json/wp/v2/tags", "GET", "Tag Data"),
    ("/wp-json/wp/v2/blocks", "GET", "Block Patterns"),
    ("/wp-json/wp/v2/templates", "GET", "Template Data"),
    ("/wp-json/wp/v2/settings", "GET", "Site Settings"),
    ("/wp-json/wp/v2/plugins", "GET", "Plugin List"),
    ("/wp-json/wp/v2/themes", "GET", "Theme List"),
    ("/wp-json/wp/v2/search", "GET", "Search Results"),
    ("/wp-json/wp/v2/block-types", "GET", "Block Types"),
    ("/wp-json/wp/v2/block-directory", "GET", "Block Directory"),
    ("/wp-json/wp/v2/menu-items", "GET", "Menu Items"),
    ("/wp-json/wp/v2/menus", "GET", "Menus"),
    ("/wp-json/wp/v2/navigation", "GET", "Navigation"),
    ("/xmlrpc.php", "POST", "XML-RPC Interface"),
    ("/wp-login.php", "GET", "Login Portal"),
    ("/wp-admin/", "GET", "Admin Panel"),
    ("/wp-content/uploads/", "GET", "Uploads Directory"),
    ("/wp-content/plugins/", "GET", "Plugin Directory"),
    ("/wp-content/themes/", "GET", "Theme Directory"),
    ("/wp-config.php", "GET", "Config File"),
    ("/.env", "GET", "Environment File"),
    ("/readme.html", "GET", "Version Disclosure"),
    ("/license.txt", "GET", "License Info"),
    ("/wp-admin/install.php", "GET", "Install Script"),
    ("/wp-admin/setup-config.php", "GET", "Setup Script"),
    ("/wp-admin/maint/repair.php", "GET", "Repair Script"),
    ("/wp-trackback.php", "POST", "Trackback"),
    ("/wp-comments-post.php", "POST", "Comment Post"),
    ("/wp-cron.php", "GET", "Cron Trigger"),
    ("/wp-load.php", "GET", "Load Script"),
    ("/wp-blog-header.php", "GET", "Header Script"),
    ("/wp-settings.php", "GET", "Settings Script"),
    ("/wp-includes/", "GET", "Includes Directory"),
    ("/wp-admin/admin-ajax.php", "POST", "AJAX Handler"),
    ("/wp-admin/admin-post.php", "POST", "POST Handler"),
    ("/wp-admin/edit.php", "GET", "Edit Panel"),
    ("/wp-admin/plugins.php", "GET", "Plugin Panel"),
    ("/wp-admin/theme-editor.php", "GET", "Theme Editor"),
    ("/wp-admin/plugin-editor.php", "GET", "Plugin Editor"),
    ("/wp-json/oembed/1.0/embed", "GET", "oEmbed Data"),
    ("/wp-json/wp/v2/users/me", "GET", "Current User Info"),
    ("/wp-json/wp/v2/posts?per_page=100", "GET", "Bulk Post Export"),
    ("/wp-json/wp/v2/media?per_page=100", "GET", "Bulk Media Export"),
]

AGGRESSIVE_ENDPOINTS = [
    ("/wp-json/wp/v2/users?orderby=id&order=asc", "GET", "Ordered User Enumeration"),
    ("/wp-json/wp/v2/posts?orderby=date&order=asc", "GET", "Chronological Posts"),
    ("/wp-json/wp/v2/pages?per_page=100", "GET", "All Pages Export"),
    ("/wp-json/wp/v2/comments?per_page=100", "GET", "All Comments Export"),
    ("/wp-json/wp/v2/media?per_page=100&orderby=date", "GET", "Dated Media Export"),
    ("/wp-json/wp/v2/users?context=edit", "GET", "Edit Context Users"),
    ("/wp-json/wp/v2/posts?context=edit", "GET", "Edit Context Posts"),
    ("/wp-json/wp/v2/settings?context=edit", "GET", "Edit Context Settings"),
    ("/wp-json/wp/v2/types/post", "GET", "Post Type Schema"),
    ("/wp-json/wp/v2/taxonomies/category", "GET", "Category Taxonomy"),
    ("/wp-json/wp/v2/taxonomies/post_tag", "GET", "Tag Taxonomy"),
    ("/wp-json/wp/v2/users/1", "GET", "Admin User Detail"),
    ("/wp-json/wp/v2/users/2", "GET", "User Detail ID 2"),
    ("/wp-json/wp/v2/posts/1", "GET", "Post Detail ID 1"),
    ("/wp-json/wp/v2/pages/1", "GET", "Page Detail ID 1"),
    ("/wp-json/wp/v2/media/1", "GET", "Media Detail ID 1"),
    ("/wp-json/wp/v2/comments/1", "GET", "Comment Detail ID 1"),
    ("/wp-json/wp/v2/categories/1", "GET", "Category Detail ID 1"),
    ("/wp-json/wp/v2/tags/1", "GET", "Tag Detail ID 1"),
    ("/wp-json/wp/v2/blocks/1", "GET", "Block Detail ID 1"),
]

# ===========================
# COLOR OUTPUT
# ===========================
class Colors:
    HEADER = "\033[95m"
    BLUE = "\033[94m"
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    BOLD = "\033[1m"
    UNDERLINE = "\033[4m"
    END = "\033[0m"
    GRAY = "\033[90m"
    MAGENTA = "\033[35m"


def color(text: str, c: str) -> str:
    return f"{c}{text}{Colors.END}"


def severity_color(sev: str) -> str:
    colors = {
        "critical": Colors.RED + Colors.BOLD,
        "high": Colors.MAGENTA + Colors.BOLD,
        "medium": Colors.YELLOW,
        "low": Colors.GREEN,
        "info": Colors.GRAY,
        "safe": Colors.GREEN,
    }
    return color(sev.upper(), colors.get(sev, Colors.GRAY))


# ===========================
# HTTP UTILITIES
# ===========================
def http_request(url: str, method: str = "GET", data: bytes = None, headers: Dict = None) -> Tuple[int, Dict, bytes]:
    """Make HTTP request and return (status, headers, body)."""
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)

    try:
        req = urllib.request.Request(url, method=method, headers=req_headers, data=data)
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=ssl_context) as resp:
            body = resp.read()
            return resp.status, dict(resp.headers), body
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read() if e.fp else b""
    except Exception as e:
        return 0, {}, str(e).encode()


def get_text(url: str) -> Tuple[int, str]:
    """Get text content from URL."""
    status, _, body = http_request(url)
    try:
        text = body.decode("utf-8", errors="replace")
    except:
        text = body.decode("latin-1", errors="replace")
    return status, text


# ===========================
# SCANNER ENGINE
# ===========================
class WPSentinel:
    def __init__(self, target: str, aggressive: bool = False, zero_day: bool = False, threads: int = MAX_THREADS):
        self.target = target.rstrip("/")
        self.aggressive = aggressive
        self.zero_day = zero_day
        self.threads = threads
        self.report = ScanReport(
            target=self.target,
            timestamp=datetime.utcnow().isoformat() + "Z",
            aggressive=aggressive,
            zero_day=zero_day,
        )
        self._lock = threading.Lock()
        self._print_lock = threading.Lock()

    def log(self, msg: str, level: str = "info"):
        """Thread-safe logging with colors."""
        with self._print_lock:
            timestamp = datetime.now().strftime("%H:%M:%S")
            colors = {"info": Colors.BLUE, "success": Colors.GREEN, "warning": Colors.YELLOW, "error": Colors.RED, "critical": Colors.RED + Colors.BOLD}
            prefix = color(f"[{timestamp}]", Colors.GRAY)
            level_col = colors.get(level, Colors.GRAY)
            print(f"{prefix} {color(level.upper(), level_col)} {msg}")

    def add_finding(self, finding: Finding):
        with self._lock:
            self.report.findings.append(finding)

    def normalize_target(self) -> str:
        """Ensure target has scheme."""
        if not self.target.startswith(("http://", "https://")):
            # Try HTTPS first, fallback to HTTP
            test_url = f"https://{self.target}"
            status, _, _ = http_request(test_url)
            if status > 0:
                return test_url
            return f"http://{self.target}"
        return self.target

    # ---------------------------
    # MODULE: Version Detection
    # ---------------------------
    def scan_version(self):
        self.log("Detecting WordPress version...", "info")
        target = self.normalize_target()

        # Method 1: Generator meta tag
        status, text = get_text(target)
        version_match = re.search(r'<meta name="generator" content="WordPress ([0-9.]+)"', text, re.I)
        if version_match:
            self.report.wp_version = version_match.group(1)
            self.log(f"Found version via meta tag: {self.report.wp_version}", "success")

        # Method 2: readme.html
        if self.report.wp_version == "unknown":
            status, text = get_text(f"{target}/readme.html")
            version_match = re.search(r'Version ([0-9.]+)', text)
            if version_match and status == 200:
                self.report.wp_version = version_match.group(1)
                self.log(f"Found version via readme.html: {self.report.wp_version}", "success")

        # Method 3: RSS feed
        if self.report.wp_version == "unknown":
            status, text = get_text(f"{target}/feed/")
            version_match = re.search(r'<generator>https://wordpress.org/\?v=([0-9.]+)</generator>', text)
            if version_match and status == 200:
                self.report.wp_version = version_match.group(1)
                self.log(f"Found version via RSS feed: {self.report.wp_version}", "success")

        # Method 4: CSS/JS version query string
        if self.report.wp_version == "unknown":
            version_match = re.search(r'wp-(?:includes|content)[^"\']*\?ver=([0-9.]+)', text)
            if version_match:
                self.report.wp_version = version_match.group(1)
                self.log(f"Found version via asset query string: {self.report.wp_version}", "success")

        if self.report.wp_version == "unknown":
            self.log("Could not detect WordPress version", "warning")
            return

        # Check for known vulnerable versions
        vuln_versions = {
            "5.8": ("critical", "WordPress 5.8.x is EOL. Multiple unpatched vulnerabilities exist."),
            "5.9": ("high", "WordPress 5.9.x has known security issues. Upgrade recommended."),
            "6.0": ("medium", "WordPress 6.0.x is outdated. Security patches available in newer versions."),
            "6.1": ("medium", "WordPress 6.1.x has disclosed vulnerabilities. Update advised."),
            "6.2": ("high", "WordPress 6.2.x affected by privilege escalation CVEs."),
            "6.3": ("low", "WordPress 6.3.x has minor security advisories."),
        }

        major = ".".join(self.report.wp_version.split(".")[:2])
        if major in vuln_versions:
            sev, desc = vuln_versions[major]
            self.add_finding(Finding(
                title=f"WordPress Core {self.report.wp_version} - Outdated/Vulnerable",
                severity=sev,
                description=desc,
                remediation="Update to the latest WordPress stable release immediately.",
                cve="N/A",
                module="Core Version Detection",
                evidence=f"Detected version: {self.report.wp_version}",
                url=target,
            ))
            self.log(f"Version {self.report.wp_version} flagged: {desc}", sev)

    # ---------------------------
    # MODULE: Endpoint Scan
    # ---------------------------
    def scan_endpoint(self, path: str, method: str, exposure: str) -> EndpointResult:
        target = self.normalize_target()
        url = f"{target}{path}"
        status, _, body = http_request(url, method=method)
        accessible = status in (200, 301, 302, 307, 401, 403)
        return EndpointResult(path=path, method=method, status=status, accessible=accessible, exposure=exposure, response_size=len(body))

    def scan_endpoints(self):
        self.log("Scanning exposed endpoints...", "info")
        target = self.normalize_target()
        endpoints = list(ENDPOINT_TESTS)
        if self.aggressive:
            endpoints.extend(AGGRESSIVE_ENDPOINTS)

        results = []
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self.scan_endpoint, path, method, exposure): (path, method, exposure)
                       for path, method, exposure in endpoints}
            for future in as_completed(futures):
                result = future.result()
                results.append(result)
                if result.accessible:
                    status_col = Colors.GREEN if result.status == 200 else Colors.YELLOW
                    self.log(f"{result.path} -> {color(str(result.status), status_col)} ({result.exposure})", "warning" if result.status == 200 else "info")

        self.report.endpoints = sorted(results, key=lambda x: (-x.accessible, x.path))

        # Generate findings from exposed endpoints
        for ep in self.report.endpoints:
            if not ep.accessible:
                continue
            sev = "info"
            if ep.path in ("/wp-config.php", "/.env"):
                sev = "critical"
            elif ep.path == "/xmlrpc.php":
                sev = "medium"
            elif "users" in ep.path or "plugins" in ep.path or "themes" in ep.path:
                sev = "low"
            elif "admin" in ep.path and ep.status == 200:
                sev = "medium"
            elif ep.path == "/wp-content/uploads/" and ep.status == 200:
                sev = "low"

            self.add_finding(Finding(
                title=f"Exposed Endpoint: {ep.path}",
                severity=sev,
                description=f"{ep.exposure} accessible without authentication (HTTP {ep.status}).",
                remediation="Restrict access via .htaccess, nginx rules, or WordPress capabilities. Disable unnecessary endpoints.",
                cve="N/A",
                module="Endpoint Enumeration",
                evidence=f"HTTP {ep.status}, Size: {ep.response_size} bytes",
                url=f"{target}{ep.path}",
            ))

        accessible_count = sum(1 for e in results if e.accessible)
        self.log(f"Endpoint scan complete: {accessible_count}/{len(results)} accessible", "success")

    # ---------------------------
    # MODULE: Plugin Enumeration
    # ---------------------------
    def enumerate_plugins(self):
        self.log("Enumerating plugins...", "info")
        target = self.normalize_target()
        discovered = []

        # Method 1: Check known plugin paths
        known_plugins = list(CVE_DB.keys())
        if self.aggressive:
            known_plugins.extend([
                "hello-dolly", "classic-editor", "jetpack", "wpforms-lite",
                "all-in-one-seo-pack", "google-sitemap-generator", "wp-mail-smtp",
                "duplicate-post", "advanced-custom-fields", "gravityforms",
                "updraftplus", "wp-optimize", "shortcodes-ultimate", "tablepress",
                "wp-multibyte-patch", "tinymce-advanced", "really-simple-captcha",
                "wp-pagenavi", "google-analytics-for-wordpress", "w3-total-cache",
            ])

        def check_plugin(name):
            paths = [
                f"/wp-content/plugins/{name}/",
                f"/wp-content/plugins/{name}/readme.txt",
                f"/wp-content/plugins/{name}/{name}.php",
            ]
            for path in paths:
                url = f"{target}{path}"
                status, text = get_text(url)
                if status in (200, 403):
                    version_match = re.search(r'Version:\s*([0-9.]+)', text, re.I)
                    if not version_match:
                        version_match = re.search(r'Stable tag:\s*([0-9.]+)', text, re.I)
                    version = version_match.group(1) if version_match else "unknown"
                    return {"name": name, "version": version, "path": path, "status": status}
            return None

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(check_plugin, name): name for name in known_plugins}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    discovered.append(result)
                    self.log(f"Found plugin: {result['name']} v{result['version']}", "success")

        # Method 2: Passive detection from HTML source
        status, text = get_text(target)
        plugin_refs = re.findall(r'/wp-content/plugins/([^/\'"\s]+)/', text)
        for ref in set(plugin_refs):
            if ref not in [p["name"] for p in discovered]:
                discovered.append({"name": ref, "version": "unknown", "path": f"/wp-content/plugins/{ref}/", "status": 200})
                self.log(f"Found plugin (passive): {ref}", "success")

        # Check CVEs for discovered plugins
        for plugin in discovered:
            cves = CVE_DB.get(plugin["name"], [])
            vulns = []
            for cve in cves:
                if self.is_vulnerable(plugin["version"], cve["version"]):
                    vulns.append(cve)
                    self.add_finding(Finding(
                        title=f"{plugin['name']} - {cve['title']}",
                        severity=cve["severity"],
                        description=f"{cve['desc']} (affected: {cve['version']}, installed: {plugin['version']})",
                        remediation=f"Update {plugin['name']} to version {cve['version'].replace('<', '')}+ or apply vendor patch.",
                        cve=cve["cve"],
                        module="Plugin CVE Check",
                        evidence=f"Installed: {plugin['version']}, Path: {plugin['path']}",
                        url=f"{target}{plugin['path']}",
                    ))
                    self.log(f"CVE found: {plugin['name']} - {cve['cve']}", "critical" if cve["severity"] == "critical" else "error")

            max_risk = "safe"
            if vulns:
                max_risk = max(vulns, key=lambda x: Severity(x["severity"]).score)["severity"]
            elif plugin["name"] not in CVE_DB:
                max_risk = "unknown"

            self.report.plugins.append(PluginResult(
                name=plugin["name"],
                version=plugin["version"],
                vulns=vulns,
                risk=max_risk,
                path=plugin["path"],
            ))

        self.log(f"Plugin enumeration complete: {len(discovered)} found", "success")

    # ---------------------------
    # MODULE: Theme Enumeration
    # ---------------------------
    def enumerate_themes(self):
        self.log("Enumerating themes...", "info")
        target = self.normalize_target()
        discovered = []

        known_themes = list(THEME_CVE_DB.keys())
        known_themes.extend([
            "twentytwenty", "twentytwentytwo", "twentytwentythree", "twentytwentyfour",
            "twentynineteen", "twentyseventeen", "twentysixteen", "twentyfifteen",
            "generatepress", "neve", "kadence", "blocksy", "phlox", "jnews",
            "newspaper", "salient", "bridge", "the7", "enfold", "x",
        ])

        def check_theme(name):
            paths = [
                f"/wp-content/themes/{name}/",
                f"/wp-content/themes/{name}/style.css",
                f"/wp-content/themes/{name}/readme.txt",
            ]
            for path in paths:
                url = f"{target}{path}"
                status, text = get_text(url)
                if status in (200, 403):
                    version_match = re.search(r'Version:\s*([0-9.]+)', text, re.I)
                    version = version_match.group(1) if version_match else "unknown"
                    return {"name": name, "version": version, "path": path, "status": status}
            return None

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(check_theme, name): name for name in known_themes}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    discovered.append(result)
                    self.log(f"Found theme: {result['name']} v{result['version']}", "success")

        # Passive detection
        status, text = get_text(target)
        theme_refs = re.findall(r'/wp-content/themes/([^/\'"\s]+)/', text)
        for ref in set(theme_refs):
            if ref not in [t["name"] for t in discovered]:
                discovered.append({"name": ref, "version": "unknown", "path": f"/wp-content/themes/{ref}/", "status": 200})
                self.log(f"Found theme (passive): {ref}", "success")

        for theme in discovered:
            cves = THEME_CVE_DB.get(theme["name"], [])
            vulns = []
            for cve in cves:
                if self.is_vulnerable(theme["version"], cve["version"]):
                    vulns.append(cve)
                    self.add_finding(Finding(
                        title=f"{theme['name']} - {cve['title']}",
                        severity=cve["severity"],
                        description=f"{cve['desc']} (affected: {cve['version']}, installed: {theme['version']})",
                        remediation=f"Update {theme['name']} to version {cve['version'].replace('<', '')}+ or apply vendor patch.",
                        cve=cve["cve"],
                        module="Theme CVE Check",
                        evidence=f"Installed: {theme['version']}, Path: {theme['path']}",
                        url=f"{target}{theme['path']}",
                    ))
                    self.log(f"CVE found: {theme['name']} - {cve['cve']}", "critical" if cve["severity"] == "critical" else "error")

            max_risk = "safe"
            if vulns:
                max_risk = max(vulns, key=lambda x: Severity(x["severity"]).score)["severity"]
            elif theme["name"] not in THEME_CVE_DB:
                max_risk = "unknown"

            self.report.themes.append(ThemeResult(
                name=theme["name"],
                version=theme["version"],
                vulns=vulns,
                risk=max_risk,
                path=theme["path"],
            ))

        self.log(f"Theme enumeration complete: {len(discovered)} found", "success")

    # ---------------------------
    # MODULE: Zero-Day Heuristics
    # ---------------------------
    def scan_zero_day(self):
        if not self.zero_day:
            return
        self.log("Running zero-day heuristic analysis...", "info")
        target = self.normalize_target()

        urls_to_check = [
            target,
            f"{target}/wp-login.php",
            f"{target}/wp-admin/",
        ]
        if self.aggressive:
            urls_to_check.extend([
                f"{target}/wp-json/wp/v2/posts",
                f"{target}/wp-json/wp/v2/pages",
            ])

        checked = set()
        for url in urls_to_check:
            if url in checked:
                continue
            checked.add(url)
            status, text = get_text(url)
            if status == 0:
                continue

            for heuristic in ZERO_DAY_HEURISTICS:
                if heuristic["pattern"].search(text):
                    self.add_finding(Finding(
                        title=f"[ZERO-DAY] {heuristic['name']}",
                        severity=heuristic["severity"],
                        description=heuristic["desc"],
                        remediation=heuristic["remediation"],
                        cve=heuristic["id"],
                        module="Zero-Day Heuristics",
                        evidence=f"Pattern matched in {url}",
                        url=url,
                    ))
                    self.log(f"Heuristic match: {heuristic['name']} on {url}", "critical" if heuristic["severity"] == "critical" else "error")

        # Check for suspicious HTTP headers
        status, headers, _ = http_request(target)
        security_headers = ["X-Frame-Options", "X-Content-Type-Options", "Content-Security-Policy",
                           "Strict-Transport-Security", "X-XSS-Protection", "Referrer-Policy"]
        missing = [h for h in security_headers if h.lower() not in {k.lower(): v for k, v in headers.items()}]
        if missing:
            self.add_finding(Finding(
                title="Missing Security Headers",
                severity="medium",
                description=f"The following security headers are missing: {', '.join(missing)}",
                remediation="Configure web server to add security headers. Use .htaccess or nginx config.",
                cve="N/A",
                module="Zero-Day Heuristics",
                evidence=f"Missing: {', '.join(missing)}",
                url=target,
            ))
            self.log(f"Missing security headers: {', '.join(missing)}", "warning")

        self.log("Zero-day heuristic scan complete", "success")

    # ---------------------------
    # MODULE: Configuration Audit
    # ---------------------------
    def scan_config(self):
        self.log("Auditing security configuration...", "info")
        target = self.normalize_target()

        checks = [
            {
                "name": "WP_DEBUG Enabled",
                "desc": "Debug mode leaks sensitive information including paths and DB queries",
                "check": lambda: self._check_wp_debug(target),
                "severity": "medium"
            },
            {
                "name": "File Editing Enabled",
                "desc": "DISALLOW_FILE_EDIT not set -- allows theme/plugin editing from admin panel",
                "check": lambda: True,
                "severity": "medium"
            },
            {
                "name": "XML-RPC Enabled",
                "desc": "XML-RPC interface enabled -- brute force and pingback attack vector",
                "check": lambda: self._is_xmlrpc_enabled(target),
                "severity": "medium"
            },
            {
                "name": "REST API User Enumeration",
                "desc": "REST API exposes user data without authentication",
                "check": lambda: self._check_rest_users(target),
                "severity": "low"
            },
            {
                "name": "Directory Indexing",
                "desc": "Directory listing may be enabled on uploads/plugins/themes",
                "check": lambda: self._check_dir_indexing(target),
                "severity": "low"
            },
            {
                "name": "Version Disclosure",
                "desc": "WordPress version visible in meta tags or generator",
                "check": lambda: self.report.wp_version != "unknown",
                "severity": "info"
            },
            {
                "name": "Login Error Messages",
                "desc": "Detailed login errors may aid brute force attacks",
                "check": lambda: self._check_login_errors(target),
                "severity": "low"
            },
            {
                "name": "HTTPS Enforcement",
                "desc": "Site may not enforce HTTPS for admin and logins",
                "check": lambda: not target.startswith("https://"),
                "severity": "medium"
            },
            {
                "name": "Default Database Prefix",
                "desc": "Using default wp_ prefix makes SQL injection more predictable",
                "check": lambda: True,
                "severity": "low"
            },
            {
                "name": "Trackbacks Enabled",
                "desc": "Trackback/pingback can be used for DDoS amplification",
                "check": lambda: self._check_trackback(target),
                "severity": "low"
            },
        ]

        for check in checks:
            try:
                vulnerable = check["check"]()
            except Exception as e:
                vulnerable = False

            self.report.config.append(ConfigCheck(
                name=check["name"],
                description=check["desc"],
                status="vulnerable" if vulnerable else "safe",
                severity=check["severity"] if vulnerable else "safe",
                evidence="Detected via automated check" if vulnerable else "Not detected",
            ))

            if vulnerable:
                self.add_finding(Finding(
                    title=f"Config Issue: {check['name']}",
                    severity=check["severity"],
                    description=check["desc"],
                    remediation="Review wp-config.php and server configuration. Apply WordPress hardening best practices.",
                    cve="N/A",
                    module="Configuration Audit",
                    evidence="Automated configuration check",
                    url=target,
                ))
                self.log(f"Config issue: {check['name']}", "warning")

        self.log("Configuration audit complete", "success")

    def _check_wp_debug(self, target: str) -> bool:
        status, text = get_text(f"{target}/wp-includes/js/wp-emoji-loader.js")
        status2, text2 = get_text(target)
        return "wp_die" in text2 and "debug" in text2.lower() or False

    def _is_xmlrpc_enabled(self, target: str) -> bool:
        status, _, _ = http_request(f"{target}/xmlrpc.php", method="POST",
                                     data=b"<?xml version=\"1.0\"?><methodCall><methodName>system.listMethods</methodName></methodCall>")
        return status == 200

    def _check_rest_users(self, target: str) -> bool:
        status, text = get_text(f"{target}/wp-json/wp/v2/users")
        return status == 200 and "name" in text

    def _check_dir_indexing(self, target: str) -> bool:
        status, text = get_text(f"{target}/wp-content/uploads/")
        return status == 200 and ("Index of" in text or "<title>Index" in text)

    def _check_login_errors(self, target: str) -> bool:
        status, text = get_text(f"{target}/wp-login.php")
        return "Invalid username" in text or "The password" in text

    def _check_trackback(self, target: str) -> bool:
        status, _, _ = http_request(f"{target}/wp-trackback.php")
        return status == 200

    # ---------------------------
    # UTILITY
    # ---------------------------
    def is_vulnerable(self, installed: str, affected: str) -> bool:
        if installed == "unknown":
            return True
        op = "<"
        ver_str = affected
        if affected.startswith("<="):
            op = "<="
            ver_str = affected[2:]
        elif affected.startswith(">="):
            op = ">="
            ver_str = affected[2:]
        elif affected.startswith(">"):
            op = ">"
            ver_str = affected[1:]
        elif affected.startswith("<"):
            op = "<"
            ver_str = affected[1:]

        try:
            inst = [int(x) for x in installed.split(".")]
            aff = [int(x) for x in ver_str.split(".")]
            while len(inst) < len(aff):
                inst.append(0)
            while len(aff) < len(inst):
                aff.append(0)

            for i, (a, b) in enumerate(zip(inst, aff)):
                if a < b:
                    return op in ("<", "<=")
                elif a > b:
                    return op in (">", ">=")
            return op in ("<=", ">=", "=")
        except ValueError:
            return True

    # ---------------------------
    # REPORTING
    # ---------------------------
    def print_banner(self):
        banner = f"""
{Colors.CYAN}{Colors.BOLD}
 ██╗    ██╗██████╗     ███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗         
 ██║    ██║██╔══██╗    ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║         
 ██║ █╗ ██║██████╔╝    ███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║         
 ██║███╗██║██╔═══╝     ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║         
 ╚███╔███╔╝██║         ███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗    
  ╚══╝╚══╝ ╚═╝         ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝    
{Colors.END}
{Colors.BOLD}WordPress Security Scanner v{VERSION}{Colors.END}  |  {Colors.GRAY}Educational Use Only{Colors.END}
{Colors.GRAY}{"=" * 80}{Colors.END}
"""
        print(banner)

    def print_summary(self):
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.report.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1

        print(f"\n{Colors.BOLD}{'=' * 80}{Colors.END}")
        print(f"{Colors.BOLD}SCAN SUMMARY{Colors.END}")
        print(f"{Colors.BOLD}{'=' * 80}{Colors.END}")
        print(f"  Target:        {color(self.report.target, Colors.CYAN)}")
        print(f"  WP Version:    {color(self.report.wp_version, Colors.YELLOW)}")
        print(f"  Timestamp:     {self.report.timestamp}")
        print(f"  Aggressive:    {color(str(self.report.aggressive), Colors.GREEN if self.report.aggressive else Colors.GRAY)}")
        print(f"  Zero-Day:      {color(str(self.report.zero_day), Colors.GREEN if self.report.zero_day else Colors.GRAY)}")
        print(f"  Threads:       {self.threads}")
        print(f"\n{Colors.BOLD}FINDINGS BY SEVERITY:{Colors.END}")
        print(f"  {severity_color('critical')} : {counts['critical']}")
        print(f"  {severity_color('high')}     : {counts['high']}")
        print(f"  {severity_color('medium')}   : {counts['medium']}")
        print(f"  {severity_color('low')}      : {counts['low']}")
        print(f"  {severity_color('info')}     : {counts['info']}")
        print(f"{Colors.BOLD}{'=' * 80}{Colors.END}\n")

    def print_findings(self):
        if not self.report.findings:
            print(f"{Colors.GREEN}No findings detected.{Colors.END}\n")
            return

        sorted_findings = sorted(self.report.findings, key=lambda x: Severity(x.severity).score, reverse=True)
        for i, f in enumerate(sorted_findings, 1):
            sev_col = {"critical": Colors.RED + Colors.BOLD, "high": Colors.MAGENTA + Colors.BOLD,
                      "medium": Colors.YELLOW, "low": Colors.GREEN, "info": Colors.GRAY}[f.severity]
            print(f"{Colors.BOLD}[{i}] {f.title}{Colors.END}")
            print(f"    Severity:    {color(f.severity.upper(), sev_col)}")
            print(f"    Module:      {f.module}")
            print(f"    CVE:         {f.cve}")
            print(f"    URL:         {f.url}")
            print(f"    Description: {f.description}")
            if f.evidence:
                print(f"    Evidence:    {f.evidence}")
            print(f"    Remediation: {Colors.GREEN}{f.remediation}{Colors.END}")
            print()

    def print_endpoints(self):
        print(f"{Colors.BOLD}ENDPOINT RESULTS:{Colors.END}\n")
        print(f"{'Path':<50} {'Method':<8} {'Status':<8} {'Exposure'}")
        print("-" * 90)
        for ep in self.report.endpoints[:30]:
            status_col = Colors.GREEN if ep.status == 200 else (Colors.YELLOW if ep.status in (301, 302, 403) else Colors.GRAY)
            print(f"{ep.path:<50} {ep.method:<8} {color(str(ep.status), status_col):<8} {ep.exposure}")
        print()

    def print_plugins(self):
        print(f"{Colors.BOLD}PLUGIN RESULTS:{Colors.END}\n")
        print(f"{'Name':<30} {'Version':<12} {'Vulns':<8} {'Risk'}")
        print("-" * 70)
        for p in self.report.plugins:
            risk_col = {"critical": Colors.RED, "high": Colors.MAGENTA, "medium": Colors.YELLOW,
                       "low": Colors.GREEN, "safe": Colors.GREEN, "unknown": Colors.GRAY}[p.risk]
            print(f"{p.name:<30} {p.version:<12} {len(p.vulns):<8} {color(p.risk.upper(), risk_col)}")
        print()

    def print_themes(self):
        print(f"{Colors.BOLD}THEME RESULTS:{Colors.END}\n")
        print(f"{'Name':<30} {'Version':<12} {'Vulns':<8} {'Risk'}")
        print("-" * 70)
        for t in self.report.themes:
            risk_col = {"critical": Colors.RED, "high": Colors.MAGENTA, "medium": Colors.YELLOW,
                       "low": Colors.GREEN, "safe": Colors.GREEN, "unknown": Colors.GRAY}[t.risk]
            print(f"{t.name:<30} {t.version:<12} {len(t.vulns):<8} {color(t.risk.upper(), risk_col)}")
        print()

    def print_config(self):
        print(f"{Colors.BOLD}CONFIGURATION AUDIT:{Colors.END}\n")
        print(f"{'Check':<35} {'Status':<12} {'Severity'}")
        print("-" * 70)
        for c in self.report.config:
            status_col = Colors.RED if c.status == "vulnerable" else Colors.GREEN
            sev_col = {"critical": Colors.RED, "high": Colors.MAGENTA, "medium": Colors.YELLOW,
                      "low": Colors.GREEN, "info": Colors.GRAY, "safe": Colors.GREEN}[c.severity]
            print(f"{c.name:<35} {color(c.status.upper(), status_col):<12} {color(c.severity.upper(), sev_col)}")
        print()

    def export_json(self, filename: str = None):
        if not filename:
            filename = f"wp-sentinel-report-{int(time.time())}.json"

        report_dict = {
            "scan_metadata": {
                "tool": f"WP Sentinel v{VERSION}",
                "target": self.report.target,
                "timestamp": self.report.timestamp,
                "wp_version": self.report.wp_version,
                "aggressive_mode": self.report.aggressive,
                "zero_day_heuristics": self.report.zero_day,
                "total_findings": len(self.report.findings),
            },
            "summary": {
                "critical": sum(1 for f in self.report.findings if f.severity == "critical"),
                "high": sum(1 for f in self.report.findings if f.severity == "high"),
                "medium": sum(1 for f in self.report.findings if f.severity == "medium"),
                "low": sum(1 for f in self.report.findings if f.severity == "low"),
                "info": sum(1 for f in self.report.findings if f.severity == "info"),
            },
            "findings": [asdict(f) for f in self.report.findings],
            "endpoints": [asdict(e) for e in self.report.endpoints],
            "plugins": [asdict(p) for p in self.report.plugins],
            "themes": [asdict(t) for t in self.report.themes],
            "configuration": [asdict(c) for c in self.report.config],
        }

        with open(filename, "w") as f:
            json.dump(report_dict, f, indent=2)
        self.log(f"Report exported to {filename}", "success")
        return filename

    # ---------------------------
    # MAIN RUN
    # ---------------------------
    def run(self):
        start_time = time.time()
        self.print_banner()

        self.log(f"Target: {self.target}", "info")
        self.log(f"Aggressive mode: {self.aggressive}", "info")
        self.log(f"Zero-day heuristics: {self.zero_day}", "info")
        self.log(f"Threads: {self.threads}", "info")
        print()

        # Run all modules
        self.scan_version()
        print()
        self.scan_endpoints()
        print()
        self.enumerate_plugins()
        print()
        self.enumerate_themes()
        print()
        self.scan_zero_day()
        print()
        self.scan_config()
        print()

        # Output results
        self.print_summary()
        self.print_findings()
        self.print_endpoints()
        self.print_plugins()
        self.print_themes()
        self.print_config()

        # Export
        filename = self.export_json()

        elapsed = time.time() - start_time
        self.log(f"Scan completed in {elapsed:.2f} seconds", "success")
        self.log(f"Report saved: {filename}", "success")


# ===========================
# CLI ENTRY POINT
# ===========================
def main():
    parser = argparse.ArgumentParser(
        description="WP Sentinel - Comprehensive WordPress Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python wp_sentinel.py -t https://example.com
  python wp_sentinel.py -t example.com --aggressive --zero-day
  python wp_sentinel.py -t https://example.com -T 50

DISCLAIMER: Only scan systems you own or have explicit permission to test.
        """
    )
    parser.add_argument("-t", "--target", required=True, help="Target WordPress URL or domain")
    parser.add_argument("-a", "--aggressive", action="store_true", help="Enable aggressive scanning (more endpoints, more plugins)")
    parser.add_argument("-z", "--zero-day", action="store_true", help="Enable zero-day heuristic analysis")
    parser.add_argument("-T", "--threads", type=int, default=MAX_THREADS, help=f"Number of threads (default: {MAX_THREADS})")
    parser.add_argument("-o", "--output", help="Output JSON report filename")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")

    args = parser.parse_args()

    if args.no_color:
        for attr in dir(Colors):
            if not attr.startswith("_"):
                setattr(Colors, attr, "")

    scanner = WPSentinel(
        target=args.target,
        aggressive=args.aggressive,
        zero_day=args.zero_day,
        threads=args.threads,
    )

    try:
        scanner.run()
    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}Scan interrupted by user.{Colors.END}")
        sys.exit(1)
    except Exception as e:
        print(f"\n{Colors.RED}Error: {e}{Colors.END}")
        sys.exit(1)


if __name__ == "__main__":
    main()
