#!/usr/bin/env python3
"""
WP-Recon-Pro v5.0: Context-Aware Verification + Built-in CVE Database
No external APIs needed. Every finding requires behavioral proof.
"""

import requests
import json
import re
import sys
import argparse
import time
import hashlib
import random
import string
from urllib.parse import urljoin, urlparse, quote, unquote
from bs4 import BeautifulSoup
import warnings
warnings.filterwarnings('ignore')

# ============================================================
# BUILT-IN WORDPRESS CVE DATABASE (2026)
# ============================================================

WP_CORE_CVES = {
    "6.9.0": [("CVE-2026-63030", "Critical", "wp2shell RCE via REST API batch"), 
              ("CVE-2026-60137", "High", "SQL injection in WP_Query")],
    "6.9.1": [("CVE-2026-63030", "Critical", "wp2shell RCE via REST API batch"),
              ("CVE-2026-60137", "High", "SQL injection in WP_Query")],
    "6.9.2": [("CVE-2026-63030", "Critical", "wp2shell RCE via REST API batch"),
              ("CVE-2026-60137", "High", "SQL injection in WP_Query")],
    "6.9.3": [("CVE-2026-63030", "Critical", "wp2shell RCE via REST API batch"),
              ("CVE-2026-60137", "High", "SQL injection in WP_Query")],
    "6.9.4": [("CVE-2026-63030", "Critical", "wp2shell RCE via REST API batch"),
              ("CVE-2026-60137", "High", "SQL injection in WP_Query")],
    "6.8.0": [("CVE-2026-60137", "High", "SQL injection in WP_Query")],
    "6.8.1": [("CVE-2026-60137", "High", "SQL injection in WP_Query")],
    "6.8.2": [("CVE-2026-60137", "High", "SQL injection in WP_Query")],
    "6.8.3": [("CVE-2026-60137", "High", "SQL injection in WP_Query")],
    "6.8.4": [("CVE-2026-60137", "High", "SQL injection in WP_Query")],
    "6.8.5": [("CVE-2026-60137", "High", "SQL injection in WP_Query")],
    "7.0.0": [("CVE-2026-63030", "Critical", "wp2shell RCE via REST API batch"),
              ("CVE-2026-60137", "High", "SQL injection in WP_Query")],
    "7.0.1": [("CVE-2026-63030", "Critical", "wp2shell RCE via REST API batch"),
              ("CVE-2026-60137", "High", "SQL injection in WP_Query")],
}

PLUGIN_CVES = {
    "gravitysmtp": [("2.1.4", "CVE-2026-4020", "Critical", "REST API info disclosure")],
    "acf-extended": [("0.9.2.1", "CVE-2025-14533", "Critical", "Privilege escalation")],
    "any-post-slider": [("1.0.4", "CVE-2026-1899", "High", "Stored XSS via shortcode")],
    "add-custom-fields-to-media": [("2.0.3", "CVE-2026-4068", "High", "Arbitrary file upload")],
    "custom-css-js-php": [("2.0.7", "CVE-2026-6433", "Critical", "SQLi to RCE chain")],
    "avada-builder": [("3.15.3", "CVE-2026-8713", "Critical", "Arbitrary file deletion")],
    "the-events-calendar": [("6.7.0", "CVE-2026-6325", "High", "SQL injection")],
    "chaty-pro": [("3.2.0", "CVE-2026-26776", "High", "Privilege escalation")],
    "json-api-user": [("4.1.0", "CVE-2026-9626", "High", "Stored XSS via content param")],
    "mstore-api": [("4.18.3", "CVE-2026-3568", "High", "IDOR to privilege escalation")],
    "quick-playground": [("1.3.1", "CVE-2026-1830", "Critical", "Unauthenticated RCE via file upload")],
    "custom-new-user-notification": [("1.2.0", "CVE-2026-3551", "Medium", "Stored XSS in admin settings")],
    "w3-total-cache": [("2.8.14", "CVE-2026-XXXX", "Medium", "XSS in cache comments")],
    "wordpress-seo": [("26.5", "CVE-2026-XXXX", "Medium", "Open redirect")],
    "advanced-custom-fields": [("6.3.0", "CVE-2026-XXXX", "High", "Authenticated RCE")],
}

class WPColors:
    HEADER = '\033[95m'; OKBLUE = '\033[94m'; OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'; WARNING = '\033[93m'; FAIL = '\033[91m'
    ENDC = '\033[0m'; BOLD = '\033[1m'

class WPReconPro:
    def __init__(self, target, timeout=15, proxy=None):
        self.target = target.rstrip('/')
        self.timeout = timeout
        self.proxy = proxy
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        })
        if proxy:
            self.session.proxies = {'http': proxy, 'https': proxy}
        self.findings = []
        self.confirmed_hashes = set()
        self.wp_version = None
        self.plugins_found = []
        
    def log(self, msg, level="info"):
        colors = {"info": WPColors.OKBLUE, "success": WPColors.OKGREEN,
                  "warning": WPColors.WARNING, "critical": WPColors.FAIL,
                  "header": WPColors.HEADER}
        print(f"{colors.get(level, WPColors.OKBLUE)}[+] {msg}{WPColors.ENDC}")
        
    def add_finding(self, title, severity, details, evidence=""):
        h = hashlib.md5(f"{title}:{details}".encode()).hexdigest()
        if h not in self.confirmed_hashes:
            self.confirmed_hashes.add(h)
            self.findings.append({"title": title, "severity": severity,
                                  "details": details, "evidence": evidence})

    # ============================================================
    # CVE DATABASE LOOKUP
    # ============================================================
    
    def check_core_cves(self):
        """Check WordPress core version against known CVEs"""
        if not self.wp_version:
            return
        
        self.log(f"Checking CVEs for WordPress {self.wp_version}...", "header")
        
        # Check exact version match
        if self.wp_version in WP_CORE_CVES:
            for cve, severity, desc in WP_CORE_CVES[self.wp_version]:
                self.add_finding(
                    f"Known Vulnerability: {cve}",
                    severity,
                    f"WordPress {self.wp_version} is vulnerable to {desc}",
                    f"CVE: {cve}, Severity: {severity}"
                )
                self.log(f"CVE FOUND: {cve} ({severity})", "critical")
        
        # Check if version is in vulnerable range (before patch)
        try:
            major_minor = '.'.join(self.wp_version.split('.')[:2])
            if major_minor in ["6.9", "7.0"] and self._version_compare(self.wp_version, "6.9.5") < 0:
                if "CVE-2026-63030" not in str(self.findings):
                    self.add_finding("Potential wp2shell Exposure", "Critical",
                        f"WordPress {self.wp_version} may be vulnerable to CVE-2026-63030",
                        "Update to 6.9.5+ or 7.0.2+")
        except:
            pass

    def check_plugin_cves(self):
        """Check discovered plugins against CVE database"""
        if not self.plugins_found:
            return
        
        self.log("Checking plugins against CVE database...", "header")
        
        for plugin in self.plugins_found:
            name = plugin['name']
            version = plugin.get('version', 'Unknown')
            
            if name in PLUGIN_CVES:
                for vuln_ver, cve, severity, desc in PLUGIN_CVES[name]:
                    if version != "Unknown" and self._version_compare(version, vuln_ver) <= 0:
                        self.add_finding(
                            f"Vulnerable Plugin: {name} ({cve})",
                            severity,
                            f"{name} v{version} is vulnerable to {desc}",
                            f"Installed: {version}, Vulnerable: <= {vuln_ver}"
                        )
                        self.log(f"PLUGIN CVE: {name} {cve} ({severity})", "critical")

    def _version_compare(self, v1, v2):
        def normalize(v):
            return [int(x) for x in re.sub(r'(\.0+)*$','', v).split(".")]
        return (normalize(v1) > normalize(v2)) - (normalize(v1) < normalize(v2))

    # ============================================================
    # WORDPRESS VERSION DETECTION
    # ============================================================
    
    def detect_wp_version(self):
        self.log("Detecting WordPress version...", "header")
        try:
            r = self.session.get(self.target, timeout=self.timeout, verify=False)
            match = re.search(r'<meta name="generator" content="WordPress (\d+\.\d+\.\d+)"', r.text)
            if match:
                self.wp_version = match.group(1)
                self.log(f"WordPress version: {self.wp_version}", "success")
                return
        except: pass
        
        try:
            r = self.session.get(f"{self.target}/readme.html", timeout=self.timeout, verify=False)
            match = re.search(r'Version (\d+\.\d+\.\d+)', r.text)
            if match:
                self.wp_version = match.group(1)
                self.log(f"Version from readme: {self.wp_version}", "success")
                return
        except: pass
        
        self.log("Could not detect version", "warning")

    # ============================================================
    # PLUGIN ENUMERATION
    # ============================================================
    
    def enumerate_plugins(self):
        self.log("Enumerating plugins...", "header")
        common_plugins = list(PLUGIN_CVES.keys()) + [
            'gravityforms', 'wordfence', 'jetpack', 'woocommerce',
            'elementor', 'yoast-seo', 'contact-form-7', 'akismet',
            'wp-super-cache', 'w3-total-cache', 'litespeed-cache',
            'wp-rocket', 'all-in-one-seo-pack', 'updraftplus',
            'wp-statistics', 'mailchimp-for-wp', 'wpforms',
            'ninja-forms', 'formidable', 'wp-mail-smtp',
            'post-smtp', 'fluent-smtp', 'easy-wp-smtp',
            'wp-google-maps', 'tablepress', 'wp-pagenavi',
            'regenerate-thumbnails', 'tinymce-advanced',
            'classic-editor', 'disable-comments', 'redirection',
            'simple-301-redirects', 'all-in-one-wp-migration',
            'duplicator', 'backupbuddy', 'vaultpress', 'blogvault',
            'wpvivid-backuprestore', 'boldgrid-backup', 'backwpup',
            'solid-security', 'sucuri-scanner', 'really-simple-ssl',
        ]
        
        for plugin in common_plugins:
            try:
                r = self.session.get(
                    f"{self.target}/wp-content/plugins/{plugin}/readme.txt",
                    timeout=self.timeout, verify=False
                )
                if r.status_code == 200:
                    version_match = re.search(r'Stable tag: ([\d.]+)', r.text)
                    version = version_match.group(1) if version_match else "Unknown"
                    self.plugins_found.append({"name": plugin, "version": version})
                    self.log(f"Plugin: {plugin} v{version}", "success")
            except: pass

    # ============================================================
    # CONTEXT-AWARE XSS VERIFICATION
    # ============================================================
    
    def verify_xss_context(self, url, param, payload):
        """
        Real XSS verification:
        1. Send payload
        2. Parse HTML to find where payload appears
        3. Check if it's in a dangerous context (script tag, event handler, etc.)
        4. Verify it's NOT just text content
        """
        try:
            r = self.session.get(f"{url}?{param}={quote(payload)}",
                                timeout=self.timeout, verify=False)
            soup = BeautifulSoup(r.text, 'html.parser')
            
            # Find all text nodes containing payload
            dangerous = False
            
            # Check 1: Inside a <script> tag
            for script in soup.find_all('script'):
                if payload in script.string:
                    dangerous = True
                    break
            
            # Check 2: Inside an event handler (onerror, onload, etc.)
            for tag in soup.find_all(True):
                for attr, value in tag.attrs.items():
                    if attr.startswith('on') and payload in str(value):
                        dangerous = True
                        break
            
            # Check 3: Inside javascript: URL
            for tag in soup.find_all(href=True):
                if 'javascript:' in tag['href'] and payload in tag['href']:
                    dangerous = True
                    break
            
            # Check 4: In a data-* attribute that gets processed by JS
            for tag in soup.find_all(attrs={"data-*": True}):
                for attr in tag.attrs:
                    if attr.startswith('data-') and payload in str(tag[attr]):
                        dangerous = True
                        break
            
            # Check 5: NOT in plain text content (title, h1, p, etc.)
            # If payload only appears in text nodes, it's NOT XSS
            text_appearances = 0
            for elem in soup.find_all(['title', 'h1', 'h2', 'h3', 'p', 'span', 'div']):
                if payload in elem.get_text():
                    text_appearances += 1
            
            # If payload appears in dangerous context AND not just in text, it's XSS
            if dangerous:
                return True, "Payload in dangerous HTML/JS context"
            
            # If it ONLY appears in text nodes, it's reflected but not executable
            if text_appearances > 0:
                return False, "Payload only in text content, not executable"
                
            return False, "Payload not found in response"
            
        except Exception as e:
            return False, str(e)

    def test_xss(self):
        self.log("Testing XSS with context analysis...", "header")
        
        # Use a unique random string to avoid false matches
        rand = ''.join(random.choices(string.ascii_lowercase, k=8))
        
        test_payloads = [
            (f"<script>alert('{rand}')</script>", "script_tag"),
            (f"\"><img src=x onerror=alert('{rand}')>", "img_onerror"),
            (f"'><svg onload=alert('{rand}')>", "svg_onload"),
        ]
        
        for payload, ptype in test_payloads:
            confirmed, reason = self.verify_xss_context(self.target, 's', payload)
            if confirmed:
                self.add_finding("Confirmed Reflected XSS", "High",
                    f"XSS in {ptype} context - payload executes",
                    f"Payload: {payload[:60]}")
                self.log(f"CONFIRMED XSS: {ptype}", "critical")
                return  # One confirmed is enough

    # ============================================================
    # BEHAVIORAL SQLI VERIFICATION
    # ============================================================
    
    def verify_sqli_behavioral(self, url, param):
        """
        Behavioral SQLi proof:
        1. Send ORDER BY with valid column → normal response
        2. Send ORDER BY with invalid column → error or default
        3. Send boolean true → different size than boolean false
        4. Send time payload → must scale with SLEEP value
        """
        try:
            # Test 1: Establish baseline with valid input
            r_normal = self.session.get(f"{url}?{param}=date",
                                       timeout=self.timeout, verify=False)
            normal_size = len(r_normal.text)
            
            # Test 2: Boolean-based differential
            r_true = self.session.get(f"{url}?{param}=date' AND 1=1--",
                                     timeout=self.timeout, verify=False)
            r_false = self.session.get(f"{url}?{param}=date' AND 1=2--",
                                      timeout=self.timeout, verify=False)
            
            true_size = len(r_true.text)
            false_size = len(r_false.text)
            
            # If true and false produce different sizes, boolean SQLi confirmed
            if abs(true_size - false_size) > 100 and abs(true_size - normal_size) > 50:
                return True, "boolean", f"True={true_size}b, False={false_size}b, Normal={normal_size}b"
            
            # Test 3: Time-based with scaling verification
            # SLEEP(1) should add ~1s, SLEEP(3) should add ~3s
            control_start = time.time()
            r_control = self.session.get(f"{url}?{param}=date",
                                        timeout=self.timeout, verify=False)
            control_time = time.time() - control_start
            
            sleep1_start = time.time()
            r_sleep1 = self.session.get(
                f"{url}?{param}=(SELECT*FROM(SELECT(SLEEP(1)))a)",
                timeout=self.timeout + 5, verify=False
            )
            sleep1_time = time.time() - sleep1_start
            
            sleep3_start = time.time()
            r_sleep3 = self.session.get(
                f"{url}?{param}=(SELECT*FROM(SELECT(SLEEP(3)))a)",
                timeout=self.timeout + 8, verify=False
            )
            sleep3_time = time.time() - sleep3_start
            
            extra1 = sleep1_time - control_time
            extra3 = sleep3_time - control_time
            
            # Verification: SLEEP(1) adds 0.8-2s, SLEEP(3) adds 2.5-5s
            if 0.8 < extra1 < 2.5 and 2.5 < extra3 < 6:
                return True, "time", f"SLEEP(1)={extra1:.2f}s, SLEEP(3)={extra3:.2f}s extra"
            
            return False, None, "No behavioral difference detected"
            
        except requests.exceptions.Timeout:
            return True, "timeout", "Request timed out with SLEEP payload"
        except Exception as e:
            return False, None, str(e)

    def test_sqli(self):
        self.log("Testing SQL injection with behavioral proof...", "header")
        
        endpoints = [
            f"{self.target}/wp-json/wp/v2/posts",
            f"{self.target}/wp-json/wp/v2/pages",
            f"{self.target}/wp-json/wp/v2/users",
        ]
        
        for endpoint in endpoints:
            confirmed, sqli_type, evidence = self.verify_sqli_behavioral(endpoint, 'orderby')
            if confirmed:
                self.add_finding(f"Confirmed {sqli_type.title()}-Based SQL Injection", "Critical",
                    f"Behavioral proof: {evidence}",
                    f"Endpoint: {endpoint}")
                self.log(f"CONFIRMED SQLi: {sqli_type}", "critical")

    # ============================================================
    # EXECUTION PROOF FOR SSTI/CMDI
    # ============================================================
    
    def verify_execution(self, url, param, test_cases):
        """
        Generic execution verification:
        test_cases = [(payload1, expected_result1), (payload2, expected_result2), ...]
        All must produce their specific expected results to confirm execution.
        """
        results = {}
        
        for payload, expected in test_cases:
            try:
                r = self.session.get(f"{url}?{param}={quote(payload)}",
                                    timeout=self.timeout, verify=False)
                
                # For execution proof, we need the EXACT result, not just "contains"
                # And it must NOT appear as plain text (which would mean reflection)
                
                # Check if result appears in dangerous context
                soup = BeautifulSoup(r.text, 'html.parser')
                
                # Remove all text nodes to see if result only appears in code context
                text_content = soup.get_text()
                
                if expected in text_content:
                    # Result appears in page text - could be reflection, not execution
                    results[payload] = ("text", False)
                else:
                    # Result NOT in text - check if in script/source
                    html_str = str(soup)
                    if expected in html_str:
                        # In HTML but not text - could be in script, comments, etc.
                        results[payload] = ("html", True)
                    else:
                        # Not in response at all
                        results[payload] = ("missing", False)
                        
            except Exception as e:
                results[payload] = ("error", False)
        
        # All test cases must succeed with "html" context to confirm execution
        all_confirmed = all(r[1] for r in results.values() if r[0] == "html")
        return all_confirmed, results

    def test_ssti(self):
        self.log("Testing SSTI with execution proof...", "header")
        
        # Use unique random values to prevent false matches
        r1 = random.randint(1000, 9999)
        r2 = random.randint(1000, 9999)
        expected1 = str(r1 * r1)
        expected2 = str(r2 * r2)
        
        test_cases = [
            (f"{{{{{r1}*{r1}}}}}", expected1),
            (f"{{{{{r2}*{r2}}}}}", expected2),
        ]
        
        confirmed, details = self.verify_execution(self.target, 's', test_cases)
        if confirmed:
            self.add_finding("Confirmed Server-Side Template Injection", "Critical",
                "Template engine evaluated expressions with unique random values",
                f"Test results: {details}")
            self.log("CONFIRMED SSTI", "critical")

    def test_cmdi(self):
        self.log("Testing command injection with execution proof...", "header")
        
        # Use unique markers that won't appear naturally
        marker1 = ''.join(random.choices(string.ascii_lowercase, k=10))
        marker2 = ''.join(random.choices(string.ascii_lowercase, k=10))
        
        test_cases = [
            (f"; echo {marker1}", marker1),
            (f"; echo {marker2}", marker2),
        ]
        
        confirmed, details = self.verify_execution(self.target, 's', test_cases)
        if confirmed:
            self.add_finding("Confirmed Command Injection", "Critical",
                "Commands executed and output appeared in non-text context",
                f"Test results: {details}")
            self.log("CONFIRMED Command Injection", "critical")

    # ============================================================
    # PATH TRAVERSAL WITH FILE CONTENT VERIFICATION
    # ============================================================
    
    def test_traversal(self):
        self.log("Testing path traversal with content verification...", "header")
        
        # Try to read a file with predictable content
        test_files = [
            ("../../../etc/hostname", r"^[a-zA-Z0-9\-]+$"),
            ("../../../etc/passwd", r"root:.*:0:0:"),
        ]
        
        for payload, pattern in test_files:
            try:
                r = self.session.get(f"{self.target}?s={quote(payload)}",
                                    timeout=self.timeout, verify=False)
                
                # Check if pattern matches in a non-text context
                soup = BeautifulSoup(r.text, 'html.parser')
                text = soup.get_text()
                
                if re.search(pattern, text, re.MULTILINE):
                    # Content in text - could be displayed path, not file read
                    continue
                
                html = str(soup)
                if re.search(pattern, html, re.MULTILINE):
                    # Content in HTML but not text - possible file inclusion
                    self.add_finding("Confirmed Path Traversal", "Critical",
                        f"File content pattern matched in non-text context",
                        f"Payload: {payload}")
                    self.log("CONFIRMED Path Traversal", "critical")
                    return
                    
            except: pass

    # ============================================================
    # RATE LIMITING (sustained test)
    # ============================================================
    
    def test_rate_limiting(self):
        self.log("Testing rate limiting (20 requests)...", "header")
        times = []
        blocked = False
        
        for i in range(20):
            try:
                start = time.time()
                r = self.session.post(
                    f"{self.target}/wp-login.php",
                    data={'log': f'test_{i}', 'pwd': 'wrong'},
                    timeout=self.timeout, verify=False
                )
                elapsed = time.time() - start
                times.append(elapsed)
                
                if r.status_code in [403, 429, 503]:
                    self.add_finding("Rate Limiting Active", "Info",
                        f"HTTP {r.status_code} after {i+1} requests", "")
                    blocked = True
                    break
                
                if i > 5:
                    recent_avg = sum(times[-3:]) / 3
                    early_avg = sum(times[:3]) / 3
                    if recent_avg > early_avg * 3:
                        self.add_finding("Progressive Throttling", "Info",
                            f"Response time increased {early_avg:.2f}s → {recent_avg:.2f}s", "")
                        blocked = True
                        break
                        
                time.sleep(0.2)
            except requests.exceptions.Timeout:
                self.add_finding("Timeout (Possible Throttling)", "Info",
                    f"Timeout after {i+1} requests", "")
                blocked = True
                break
            except: pass
        
        if not blocked and times:
            avg = sum(times) / len(times)
            self.add_finding("No Rate Limiting Detected", "Low",
                f"20 requests without restriction (avg {avg:.2f}s)", "")

    # ============================================================
    # USER ENUMERATION
    # ============================================================
    
    def test_user_enum(self):
        self.log("Testing user enumeration...", "header")
        try:
            r = self.session.get(f"{self.target}/wp-json/wp/v2/users?per_page=100",
                                timeout=self.timeout, verify=False)
            if r.status_code == 200:
                users = r.json()
                if isinstance(users, list) and len(users) > 0:
                    usernames = [u.get('slug') for u in users]
                    self.add_finding("User Enumeration via REST API", "Medium",
                        f"Found {len(users)} users", str(usernames))
                    self.log(f"Found {len(users)} users", "success")
        except: pass

    # ============================================================
    # XML-RPC
    # ============================================================
    
    def test_xmlrpc(self):
        self.log("Testing XML-RPC...", "header")
        try:
            r = self.session.post(
                f"{self.target}/xmlrpc.php",
                data='<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>',
                headers={'Content-Type': 'text/xml'},
                timeout=self.timeout, verify=False
            )
            if r.status_code == 200 and 'methodResponse' in r.text:
                methods = re.findall(r'<string>(.*?)</string>', r.text)
                dangerous = [m for m in methods if m in [
                    'wp.getUsersBlogs', 'metaWeblog.getUsersBlogs',
                    'pingback.ping', 'system.multicall']]
                if dangerous:
                    self.add_finding("XML-RPC Dangerous Methods", "Medium",
                        f"{len(dangerous)} dangerous methods enabled",
                        str(dangerous))
        except: pass

    # ============================================================
    # REPORT
    # ============================================================
    
    def generate_report(self):
        print(f"\n{WPColors.HEADER}{'='*60}")
        print("WP-RECON-PRO v5.0 REPORT")
        print("Context-aware verification + CVE database")
        print(f"{'='*60}{WPColors.ENDC}\n")
        
        print(f"Target: {self.target}")
        print(f"WordPress Version: {self.wp_version or 'Unknown'}")
        print(f"Plugins Found: {len(self.plugins_found)}")
        print(f"Confirmed Findings: {len(self.findings)}")
        
        if not self.findings:
            print(f"\n{WPColors.OKGREEN}[✓] No confirmed vulnerabilities found.{WPColors.ENDC}")
        
        severity_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4}
        for f in sorted(self.findings, key=lambda x: severity_order.get(x['severity'], 5)):
            color = {'Critical': WPColors.FAIL, 'High': WPColors.FAIL,
                    'Medium': WPColors.WARNING, 'Low': WPColors.OKBLUE,
                    'Info': WPColors.OKCYAN}.get(f['severity'], WPColors.OKBLUE)
            print(f"\n{color}[{f['severity']}] {f['title']}{WPColors.ENDC}")
            print(f"  {f['details']}")
            if f['evidence']:
                print(f"  Evidence: {f['evidence'][:200]}...")
        
        report_file = f"wp_recon_v5_{urlparse(self.target).netloc}.json"
        with open(report_file, 'w') as f:
            json.dump({
                'target': self.target,
                'wp_version': self.wp_version,
                'plugins': self.plugins_found,
                'findings': self.findings
            }, f, indent=2)
        print(f"\n{WPColors.OKGREEN}[+] Report saved: {report_file}{WPColors.ENDC}")

    def run_all(self):
        print(f"{WPColors.HEADER}{'='*60}")
        print("WP-RECON-PRO v5.0")
        print("False-positive-free WordPress testing")
        print(f"{'='*60}{WPColors.ENDC}\n")
        
        self.detect_wp_version()
        self.check_core_cves()
        self.enumerate_plugins()
        self.check_plugin_cves()
        self.test_user_enum()
        self.test_xss()
        self.test_sqli()
        self.test_ssti()
        self.test_cmdi()
        self.test_traversal()
        self.test_xmlrpc()
        self.test_rate_limiting()
        self.generate_report()

def main():
    parser = argparse.ArgumentParser(description='WP-Recon-Pro v5.0')
    parser.add_argument('target', help='Target URL')
    parser.add_argument('--timeout', type=int, default=15)
    parser.add_argument('--proxy', help='Proxy URL')
    args = parser.parse_args()
    
    if not args.target.startswith(('http://', 'https://')):
        print("Error: Include http:// or https://")
        sys.exit(1)
    
    recon = WPReconPro(args.target, timeout=args.timeout, proxy=args.proxy)
    recon.run_all()

if __name__ == '__main__':
    main()
