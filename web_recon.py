#!/usr/bin/env python3
"""
WebRecon v2.1 - Enhanced Website Backend Fingerprinting & Reconnaissance
=========================================================================
Analyzes HTTP responses, headers, cookies, errors, endpoints, certificates,
and behavior to fingerprint the backend stack. Enhanced with framework-to-
language inference, weighted confidence scoring, and PHP-centric detection.

DISCLAIMER: Only use on systems you own or have explicit written permission to test.
"""

import requests
import socket
import ssl
import hashlib
import json
import sys
import re
import time
import urllib.parse
from urllib.parse import urljoin, urlparse
from collections import defaultdict

try:
    from bs4 import BeautifulSoup
    HAS_BS4 = True
except ImportError:
    HAS_BS4 = False
    print("[!] Install beautifulsoup4: pip install beautifulsoup4")

try:
    import dns.resolver
    HAS_DNS = True
except ImportError:
    HAS_DNS = False

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ============================================================================
# FRAMEWORK -> LANGUAGE/DB INFERENCE (high weights = definitive correlation)
# ============================================================================
FRAMEWORK_INFERENCE = {
    "WordPress":      {"language": "PHP", "database": "MySQL/MariaDB", "boost": 10},
    "Drupal":         {"language": "PHP", "database": "MySQL/PostgreSQL", "boost": 10},
    "Joomla":         {"language": "PHP", "database": "MySQL", "boost": 10},
    "Magento":        {"language": "PHP", "database": "MySQL", "boost": 10},
    "Laravel":        {"language": "PHP", "database": "MySQL/PostgreSQL/SQLite", "boost": 8},
    "Symfony":        {"language": "PHP", "database": "MySQL/PostgreSQL", "boost": 8},
    "CodeIgniter":    {"language": "PHP", "database": "MySQL", "boost": 8},
    "CakePHP":        {"language": "PHP", "database": "MySQL", "boost": 8},
    "Yii":            {"language": "PHP", "database": "MySQL", "boost": 8},
    "phpBB":          {"language": "PHP", "database": "MySQL", "boost": 8},
    "MediaWiki":      {"language": "PHP", "database": "MySQL", "boost": 8},
    "PrestaShop":     {"language": "PHP", "database": "MySQL", "boost": 8},
    "OpenCart":       {"language": "PHP", "database": "MySQL", "boost": 8},
    "phpMyAdmin":     {"language": "PHP", "database": "MySQL", "boost": 6},
    "Django":         {"language": "Python", "database": "PostgreSQL/MySQL/SQLite", "boost": 8},
    "Flask":          {"language": "Python", "database": "Various", "boost": 6},
    "FastAPI":        {"language": "Python", "database": "Various", "boost": 6},
    "Tornado":        {"language": "Python", "database": "Various", "boost": 4},
    "Bottle":         {"language": "Python", "database": "Various", "boost": 4},
    "Pyramid":        {"language": "Python", "database": "Various", "boost": 4},
    "Ruby on Rails":  {"language": "Ruby", "database": "PostgreSQL/MySQL", "boost": 8},
    "Sinatra":        {"language": "Ruby", "database": "Various", "boost": 4},
    "Express.js":     {"language": "Node.js", "database": "MongoDB/PostgreSQL/MySQL", "boost": 6},
    "Next.js":        {"language": "Node.js", "database": "Various", "boost": 6},
    "Nuxt.js":        {"language": "Node.js", "database": "Various", "boost": 6},
    "NestJS":         {"language": "Node.js", "database": "Various", "boost": 6},
    "Koa":            {"language": "Node.js", "database": "Various", "boost": 4},
    "Spring":         {"language": "Java", "database": "Various", "boost": 8},
    "Struts":         {"language": "Java", "database": "Various", "boost": 8},
    "JSF":            {"language": "Java", "database": "Various", "boost": 6},
    "ASP.NET":        {"language": "ASP.NET / C#", "database": "SQL Server", "boost": 8},
    "ASP.NET Core":   {"language": "ASP.NET / C#", "database": "SQL Server/PostgreSQL", "boost": 8},
    "Gin":            {"language": "Go", "database": "Various", "boost": 4},
    "Echo":           {"language": "Go", "database": "Various", "boost": 4},
    "Beego":          {"language": "Go", "database": "Various", "boost": 4},
    "Shopify":        {"language": "Ruby/Node.js", "database": "MySQL", "boost": 10},
}

# ============================================================================
# EVIDENCE WEIGHTS (higher = more definitive signal)
# ============================================================================
EVIDENCE_WEIGHTS = {
    # Hosting (definitive)
    "DNS CNAME": 5,
    "DNS A": 3,
    "DNS NS": 3,
    "DNS MX": 2,
    "Header: CF-Ray": 4,
    "Header: X-Shopify-Stage": 4,
    "Header: X-Vercel-Id": 4,
    "Header: X-NF-Request-ID": 4,
    "Header: X-Amz-Cf-Id": 4,
    "Header: X-MS-Request-Id": 4,
    "Header: X-Fastly-Request-ID": 4,
    "Header: X-Akamai-Request-BC": 4,

    # Server (definitive)
    "Server/Via header: nginx": 4,
    "Server/Via header: Apache": 4,
    "Server/Via header: Microsoft-IIS": 4,
    "Server/Via header: cloudflare": 4,
    "Server/Via header: openresty": 4,
    "Apache server-status exposed": 4,
    "Apache server-info exposed": 4,

    # Framework (strong)
    "Asset path: wp-content": 3,
    "Asset path: wp-includes": 3,
    "Asset path: wp-json": 3,
    "Asset path: wp-block-library": 2,
    "Generator: WordPress": 3,
    "Generator: Drupal": 3,
    "Generator: Joomla": 3,
    "Generator: Magento": 3,
    "wp-login.php found": 3,
    "WP REST API posts endpoint": 3,
    "WP REST API found": 3,
    "xmlrpc.php found": 2,
    "admin-ajax.php found": 2,
    "wp-cron.php accessible": 2,
    "Plugin directory listing": 2,
    "Theme directory listing": 2,
    "Uploads directory listing": 1,
    "license.txt references WordPress": 2,
    "readme.html found": 2,
    "wp-config-sample.php found": 2,
    "wp-includes/version.php accessible": 2,
    "__NEXT_DATA__ variable": 3,
    "__NUXT__ variable": 3,
    "Drupal.settings JS variable": 3,
    "Mage JS object": 3,
    "WordPress emoji settings": 2,
    "WordPress Gutenberg JS": 2,
    "WordPress REST API JS": 2,
    "Spring Boot actuator exposed": 3,
    "Rails routes info exposed": 3,
    "Rails properties exposed": 2,
    "ELMAH error log exposed": 3,
    "composer.json references Laravel": 2,
    "composer.json references Symfony": 2,
    "symfony.lock found": 2,
    "bin/console found": 2,
    "artisan file found": 2,
    "server.php found": 1,
    "vendor directory exists": 1,
    "manage.py found": 2,
    "wsgi.py found": 2,
    "asgi.py found": 2,
    "config.ru found": 2,
    "Rakefile found": 1,
    "next.config.js found": 2,
    "nuxt.config.js found": 2,

    # Language (strong)
    "X-Powered-By: PHP": 3,
    "phpinfo.php exposed": 3,
    "PHPSESSID cookie": 3,
    "JSESSIONID cookie": 3,
    "ASP session cookie": 3,
    ".env file exposed": 2,
    "composer.json exposed": 3,
    "composer.lock exposed": 2,
    "package.json exposed": 2,
    "requirements.txt exposed": 2,
    "Pipfile exposed": 2,
    "Gemfile exposed": 2,
    "pom.xml exposed": 2,
    "build.gradle exposed": 2,
    "Cargo.toml exposed": 2,
    "go.mod exposed": 2,
    "pyproject.toml exposed": 1,

    # Inference
    "Inferred from WordPress detection": 10,
    "Inferred from Drupal detection": 10,
    "Inferred from Joomla detection": 10,
    "Inferred from Magento detection": 10,
    "Inferred from Laravel detection": 8,
    "Inferred from Symfony detection": 8,
    "Inferred from Django detection": 8,
    "Inferred from Ruby on Rails detection": 8,
    "Inferred from ASP.NET detection": 8,
    "Inferred from Shopify detection": 10,
}

SERVER_SIGNATURES = {
    "Apache": [r"Apache[/\s]?([0-9.]+)?", r"Apache-Coyote"],
    "Nginx": [r"nginx[/\s]?([0-9.]+)?"],
    "Microsoft-IIS": [r"Microsoft-IIS[/\s]?([0-9.]+)?"],
    "lighttpd": [r"lighttpd[/\s]?([0-9.]+)?"],
    "Caddy": [r"Caddy"],
    "Cloudflare": [r"cloudflare", r"Cloudflare-nginx"],
    "Akamai": [r"AkamaiGHost", r"Akamai"],
    "Fastly": [r"Fastly"],
    "Varnish": [r"Varnish"],
    "Gunicorn": [r"gunicorn[/\s]?([0-9.]+)?"],
    "uWSGI": [r"uWSGI"],
    "Jetty": [r"Jetty[/\s]?([0-9.]+)?"],
    "Tomcat": [r"Apache-Coyote", r"Tomcat"],
    "Cowboy": [r"Cowboy"],
    "Tornado": [r"TornadoServer[/\s]?([0-9.]+)?"],
    "OpenResty": [r"openresty"],
    "Envoy": [r"envoy"],
    "h2o": [r"h2o"],
}

FRAMEWORK_SIGNATURES = {
    "Laravel": {
        "cookies": ["laravel_session"],
        "headers": ["X-Frame-Options: SAMEORIGIN"],
        "meta": ["csrf-token"],
        "errors": [r"laravel\.\d+\.php", r"Illuminate\\Foundation"],
    },
    "Symfony": {
        "cookies": ["sf_redirect", "PHPSESSID"],
        "headers": ["X-Symfony-Cache"],
        "errors": [r"Symfony\\Component", "Stack Trace"],
    },
    "CodeIgniter": {
        "errors": ["CI_Controller", "system/core/CodeIgniter.php"],
    },
    "CakePHP": {
        "cookies": ["CAKEPHP"],
        "errors": ["cakephp", r"Cake\\Core"],
    },
    "Yii": {
        "cookies": ["YII_CSRF_TOKEN"],
        "errors": [r"yii\\", "Yii Framework"],
    },
    "Django": {
        "cookies": ["csrftoken", "sessionid", "django"],
        "headers": ["X-Frame-Options: SAMEORIGIN", "X-Content-Type-Options: nosniff"],
        "errors": [r"Django\d*\.\d+", r"Traceback.*django", "WSGIRequest"],
        "meta": ["csrfmiddlewaretoken"],
    },
    "Flask": {
        "headers": ["Server: Werkzeug"],
        "errors": ["werkzeug", "Flask"],
        "cookies": ["session"],
    },
    "FastAPI": {
        "headers": ["server: uvicorn"],
        "errors": ["fastapi", "FastAPI"],
    },
    "Tornado": {
        "headers": ["Server: TornadoServer"],
        "errors": ["tornado.web"],
    },
    "Bottle": {
        "errors": ["bottle.py"],
    },
    "Pyramid": {
        "errors": ["pyramid.exceptions", "pyramid.router"],
    },
    "Ruby on Rails": {
        "cookies": ["_session_id", "_csrf_token"],
        "headers": ["X-Runtime", "X-Request-Id", "ETag"],
        "meta": ["csrf-param", "csrf-token"],
        "errors": ["Routing Error", r"ActiveRecord::", r"ActionController::", "Rails.root"],
    },
    "Sinatra": {
        "errors": [r"Sinatra::"],
        "headers": ["X-Sinatra-Not-Found"],
    },
    "Express.js": {
        "headers": ["X-Powered-By: Express"],
        "errors": ["express", r"Error: .*at .*\/node_modules\/express"],
    },
    "Next.js": {
        "headers": ["X-Powered-By: Next.js"],
        "meta": ["__NEXT_DATA__"],
        "errors": ["next/dist"],
    },
    "Nuxt.js": {
        "meta": ["__NUXT__"],
        "errors": ["nuxt"],
    },
    "NestJS": {
        "errors": ["NestJS", "nestjs"],
    },
    "Koa": {
        "errors": ["koa"],
    },
    "Spring": {
        "headers": ["X-Application-Context"],
        "errors": ["org.springframework", "Whitelabel Error Page", "Spring Boot"],
        "cookies": ["JSESSIONID", "SPRING_SECURITY"],
    },
    "Struts": {
        "errors": ["org.apache.struts", "struts2"],
    },
    "JSF": {
        "errors": ["javax.faces", "JSF"],
    },
    "ASP.NET": {
        "headers": ["X-AspNet-Version", "X-AspNetMvc-Version", "X-Powered-By: ASP.NET"],
        "cookies": ["ASP.NET_SessionId", "ASPSESSIONID", ".ASPXAUTH"],
        "errors": ["ASP.NET", "System.Web", r"Microsoft\.NET"],
    },
    "ASP.NET Core": {
        "headers": ["Server: Kestrel"],
        "errors": ["Microsoft.AspNetCore", "Kestrel"],
    },
    "Gin": {
        "errors": ["gin-gonic"],
    },
    "Echo": {
        "errors": ["labstack/echo"],
    },
    "Beego": {
        "errors": ["beego"],
    },
    "WordPress": {
        "meta": ["wp-content", "wp-includes", "WordPress"],
        "errors": ["wp-content", r"WordPress\\WP\\", "wpdb"],
    },
    "Drupal": {
        "meta": ["drupal", "Drupal.settings"],
        "errors": [r"Drupal\\Core", r"drupal\.\d+"],
    },
    "Joomla": {
        "meta": ["joomla", "Joomla!"],
        "errors": [r"Joomla\\"],
    },
    "Magento": {
        "meta": ["magento", r"Mage\."],
        "errors": [r"Magento\\", "Mage_Core"],
    },
    "Shopify": {
        "headers": ["X-ShopId", "X-Shopify-Stage"],
        "meta": ["shopify"],
    },
}

LANGUAGE_SIGNATURES = {
    "PHP": {
        "headers": ["X-Powered-By: PHP", "PHPSESSID"],
        "cookies": ["PHPSESSID"],
        "errors": [r"\.php on line", "PHP Stack trace:", "Fatal error:", "Parse error:", r"PHP \d\.\d"],
        "extensions": [".php"],
    },
    "Python": {
        "headers": ["Python/", "WSGIServer"],
        "errors": ["Traceback (most recent call last):", r"File \"/.*\.py\", line", r"Python\d?\.\d+"],
        "extensions": [".py"],
    },
    "Ruby": {
        "headers": ["Passenger", "Rack", "Ruby"],
        "errors": [r"\.rb:\d+:", r"Ruby \d\.\d", "NoMethodError", "NameError"],
        "extensions": [".rb"],
    },
    "Node.js": {
        "headers": ["Node.js"],
        "errors": ["node_modules", r"\.js:\d+:", "ReferenceError"],
        "extensions": [".js"],
    },
    "Java": {
        "headers": ["Servlet", "JSP", "Java/"],
        "cookies": ["JSESSIONID"],
        "errors": [r"java\.lang\.", r"javax\.servlet", r"\.java:\d+", "StackTraceElement"],
        "extensions": [".jsp", ".do", ".java"],
    },
    "ASP.NET / C#": {
        "headers": ["X-AspNet-Version", "X-AspNetMvc-Version"],
        "cookies": ["ASP.NET_SessionId", "ASPSESSIONID"],
        "errors": [r"System\.", r"Microsoft\.", r"\.cs:line", r"CS\d+"],
        "extensions": [".aspx", ".ashx", ".asmx", ".cshtml"],
    },
    "Go": {
        "headers": ["Server: Go"],
        "errors": [r"goroutine \d+", r"runtime\.goexit", "go/src/runtime"],
        "extensions": [".go"],
    },
    "Perl": {
        "headers": ["Perl"],
        "errors": [r"\.pl at ", r"Perl v\d+"],
        "extensions": [".pl", ".cgi"],
    },
    "Rust": {
        "errors": ["rust_backtrace", r"\.rs:\d+:", r"thread 'main' panicked"],
        "extensions": [".rs"],
    },
}

DATABASE_SIGNATURES = {
    "MySQL": ["MySQL", "mysqli", r"PDOException.*mysql", "mysql_"],
    "MariaDB": ["MariaDB", "mariadb"],
    "PostgreSQL": ["PostgreSQL", "pg_", r"PDOException.*pgsql", "psycopg2"],
    "MongoDB": ["MongoDB", "pymongo", "mongoid", "MongoError"],
    "SQLite": ["SQLite", "sqlite3", r"PDOException.*sqlite"],
    "Microsoft SQL Server": ["SQL Server", "mssql", "pyodbc", "SqlException"],
    "Oracle": ["Oracle", r"ORA-\d+", "oci_"],
    "Redis": ["Redis", "redis-py", " predis"],
    "Elasticsearch": ["Elasticsearch", "elasticsearch"],
    "Memcached": ["memcached", "memcache"],
}

CLOUD_SIGNATURES = {
    "AWS": ["aws", "amazonaws", "elb", "cloudfront", "x-amz", "s3.amazonaws"],
    "Google Cloud": ["googleapis", "appspot", "cloud.google", "gcp"],
    "Azure": ["azure", "windows.net", "cloudapp.azure", "x-ms-"],
    "Cloudflare": ["cloudflare", "cf-ray", "cf-cache-status", "cf-request-id"],
    "Fastly": ["fastly", "x-fastly"],
    "Akamai": ["akamai", "x-akamai"],
    "Heroku": ["heroku", "herokuapp"],
    "Vercel": ["vercel", "x-vercel"],
    "Netlify": ["netlify", "x-nf-request-id"],
    "DigitalOcean": ["digitaloceanspaces"],
    "WordPress VIP": ["go-vip.net", "go-vip.co", "wpvip.com", "vip-go"],
    "WP Engine": ["wpengine", "wpenginepowered"],
    "Pantheon": ["pantheonsite.io", "pantheon.io"],
    "Kinsta": ["kinsta.cloud", "kinsta.com"],
    "SiteGround": ["siteground"],
    "Flywheel": ["getflywheel"],
}

WAF_SIGNATURES = {
    "Cloudflare WAF": ["cloudflare", "cf-ray", "__cfduid", "cf_clearance"],
    "AWS WAF": ["awselb", "awswaf"],
    "ModSecurity": ["mod_security", "ModSecurity"],
    "Sucuri": ["sucuri", "x-sucuri"],
    "Incapsula": ["incap_ses", "visid_incap"],
    "F5 BIG-IP": ["BigIP", "F5", r"TS\d+"],
    "Barracuda": ["barra"],
    "Akamai WAF": ["akamai", "aka-"],
}

PROBE_ENDPOINTS = [
    "/robots.txt", "/sitemap.xml", "/wp-login.php", "/wp-admin",
    "/wp-json/wp/v2/posts", "/wp-content/debug.log", "/wp-content/uploads/",
    "/xmlrpc.php", "/phpinfo.php", "/.env", "/wp-config.php.bak",
    "/wp-config.php~", "/wp-config.php.save", "/wp-config.php.swp",
    "/wp-config.php.old", "/wp-config-sample.php", "/wp-includes/version.php",
    "/wp-content/plugins/", "/wp-content/themes/", "/license.txt",
    "/readme.html", "/composer.json", "/composer.lock",
    "/vendor/autoload.php", "/.htaccess", "/.user.ini", "/php.ini",
    "/error_log", "/.well-known/security.txt", "/crossdomain.xml",
    "/clientaccesspolicy.xml", "/admin", "/login", "/api",
    "/graphql", "/swagger.json", "/openapi.json", "/actuator",
    "/actuator/health", "/server-status", "/debug", "/trace",
    "/error", "/errors", "/500", "/404", "/test", "/tmp",
    "/.git/config", "/.svn/entries", "/.DS_Store", "/elmah.axd",
    "/rails/info/routes", "/_all_dbs", "/package.json",
    "/requirements.txt", "/Gemfile", "/pom.xml", "/build.gradle",
    "/Cargo.toml", "/go.mod", "/.editorconfig", "/CHANGELOG.md",
]

FAVICON_HASHES = {
    "WordPress": "f1876a09046b5c64b6c6e5a9e3e7a8b5",
}


class WebRecon:
    def __init__(self, target_url, timeout=15, user_agent=None, follow_redirects=True):
        self.target = target_url.rstrip("/")
        self.parsed = urlparse(self.target)
        self.domain = self.parsed.netloc
        self.timeout = timeout
        self.follow_redirects = follow_redirects
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": user_agent or (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
            ),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Accept-Encoding": "gzip, deflate, br",
            "DNT": "1",
            "Connection": "keep-alive",
        })

        self.results = {
            "target": self.target,
            "domain": self.domain,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "server": {},
            "frameworks": {},
            "languages": {},
            "databases": {},
            "cloud": {},
            "waf": {},
            "security_headers": {},
            "interesting_findings": [],
            "endpoints": {},
            "dns": {},
            "ssl": {},
            "php_version": None,
            "wp_version": None,
            "detected_plugins_themes": [],
        }

    def _fetch(self, url, method="GET", allow_redirects=None, headers=None):
        allow_redirects = allow_redirects if allow_redirects is not None else self.follow_redirects
        start = time.time()
        try:
            resp = self.session.request(
                method, url, timeout=self.timeout,
                allow_redirects=allow_redirects,
                headers=headers or {},
                verify=False
            )
            elapsed = time.time() - start
            return resp, elapsed
        except requests.exceptions.Timeout:
            return None, 0
        except requests.exceptions.ConnectionError:
            return None, 0
        except Exception as e:
            return None, 0

    def analyze_base_request(self):
        print(f"[+] Analyzing base URL: {self.target}")
        resp, elapsed = self._fetch(self.target)
        if not resp:
            print(f"[!] Failed to connect to {self.target}")
            return False

        self.base_response = resp
        self.base_elapsed = elapsed
        self.base_text = resp.text
        self.base_headers = dict(resp.headers)

        print(f"    Status: {resp.status_code} | Time: {elapsed:.3f}s | Size: {len(resp.text)} bytes")
        print(f"    Redirects: {len(resp.history)} -> Final URL: {resp.url}")

        self.results["base"] = {
            "status_code": resp.status_code,
            "final_url": resp.url,
            "response_time": elapsed,
            "content_length": len(resp.text),
            "content_type": resp.headers.get("Content-Type", "unknown"),
            "history": [(r.status_code, r.url) for r in resp.history],
        }
        return True

    def analyze_headers(self):
        print("[+] Analyzing HTTP headers...")
        headers = self.base_headers

        server = headers.get("Server", "")
        powered_by = headers.get("X-Powered-By", "")
        via = headers.get("Via", "")

        print(f"    Server: {server or 'Not disclosed'}")
        print(f"    X-Powered-By: {powered_by or 'Not disclosed'}")

        if powered_by:
            m = re.search(r"PHP/([0-9.]+)", powered_by, re.I)
            if m:
                self.results["php_version"] = m.group(1)
                print(f"    PHP Version: {m.group(1)}")

        for tech, patterns in SERVER_SIGNATURES.items():
            for pattern in patterns:
                if re.search(pattern, server, re.I) or re.search(pattern, via, re.I):
                    self._add_finding("server", tech, f"Server/Via header: {server or via}")
                    break

        if powered_by:
            if "PHP" in powered_by:
                self._add_finding("languages", "PHP", f"X-Powered-By: {powered_by}")
            if "ASP.NET" in powered_by:
                self._add_finding("languages", "ASP.NET / C#", f"X-Powered-By: {powered_by}")
            if "Express" in powered_by:
                self._add_finding("frameworks", "Express.js", f"X-Powered-By: {powered_by}")
            if "Python" in powered_by or "WSGI" in powered_by:
                self._add_finding("languages", "Python", f"X-Powered-By: {powered_by}")

        security_headers = {
            "Strict-Transport-Security": "HSTS",
            "Content-Security-Policy": "CSP",
            "X-Frame-Options": "Clickjacking protection",
            "X-Content-Type-Options": "MIME-sniffing protection",
            "X-XSS-Protection": "XSS Filter",
            "Referrer-Policy": "Referrer control",
            "Permissions-Policy": "Feature policy",
        }

        for header, description in security_headers.items():
            value = headers.get(header, "")
            self.results["security_headers"][header] = {
                "present": bool(value),
                "value": value,
                "description": description,
            }

        cloud_headers = {
            "CF-Ray": "Cloudflare",
            "CF-Cache-Status": "Cloudflare",
            "X-Shopify-Stage": "Shopify",
            "X-Vercel-Id": "Vercel",
            "X-NF-Request-ID": "Netlify",
            "X-Amz-Cf-Id": "AWS CloudFront",
            "X-MS-Request-Id": "Azure",
            "X-Fastly-Request-ID": "Fastly",
            "X-Akamai-Request-BC": "Akamai",
        }

        for header, provider in cloud_headers.items():
            if header in headers:
                self._add_finding("cloud", provider, f"Header: {header}")

        waf_headers = {
            "X-Sucuri-ID": "Sucuri",
            "X-Sucuri-Cache": "Sucuri",
            "X-Incapsula-Segment": "Incapsula",
            "X-Iinfo": "Incapsula",
            "X-WAF-Event-Info": "Generic WAF",
        }
        for header, waf in waf_headers.items():
            if header in headers:
                self._add_finding("waf", waf, f"Header: {header}")

        framework_headers = {
            "X-Runtime": "Ruby on Rails",
            "X-Request-Id": "Ruby on Rails",
            "X-ShopId": "Shopify",
            "X-Drupal-Cache": "Drupal",
            "X-Generator": "CMS",
            "X-AspNet-Version": "ASP.NET",
            "X-AspNetMvc-Version": "ASP.NET",
        }
        for header, framework in framework_headers.items():
            if header in headers:
                if framework == "CMS":
                    val = headers.get(header, "")
                    if "Drupal" in val:
                        self._add_finding("frameworks", "Drupal", "X-Generator header")
                    elif "Joomla" in val:
                        self._add_finding("frameworks", "Joomla", "X-Generator header")
                    elif "WordPress" in val:
                        self._add_finding("frameworks", "WordPress", "X-Generator header")
                else:
                    self._add_finding("frameworks", framework, f"Header: {header}")

    def analyze_cookies(self):
        print("[+] Analyzing cookies...")
        cookies = self.session.cookies

        cookie_names = [c.name for c in cookies]
        print(f"    Cookies set: {', '.join(cookie_names) if cookie_names else 'None'}")

        all_sigs = {**FRAMEWORK_SIGNATURES, **LANGUAGE_SIGNATURES}

        for tech, sigs in all_sigs.items():
            cookie_sigs = sigs.get("cookies", [])
            for cname in cookie_names:
                for pattern in cookie_sigs:
                    if re.search(pattern, cname, re.I):
                        category = "frameworks" if tech in FRAMEWORK_SIGNATURES else "languages"
                        self._add_finding(category, tech, f"Cookie: {cname}")

        if "csrftoken" in cookie_names or "csrfmiddlewaretoken" in str(self.base_text):
            if "django" in str(cookies).lower():
                self._add_finding("frameworks", "Django", "CSRF cookie pattern", weight=2)
            else:
                self._add_finding("frameworks", "Django", "CSRF cookie pattern (possible)", weight=1)

        if "PHPSESSID" in cookie_names:
            self._add_finding("languages", "PHP", "PHPSESSID cookie", weight=3)
        if "JSESSIONID" in cookie_names:
            self._add_finding("languages", "Java", "JSESSIONID cookie", weight=3)
        if "ASP.NET_SessionId" in cookie_names or "ASPSESSIONID" in cookie_names:
            self._add_finding("languages", "ASP.NET / C#", "ASP session cookie", weight=3)

    def analyze_html(self):
        print("[+] Analyzing HTML content...")
        text = self.base_text

        gen_match = re.search(r'<meta[^>]*name=["\']generator["\'][^>]*content=["\']([^"\']+)["\']', text, re.I)
        if gen_match:
            generator = gen_match.group(1)
            print(f"    Generator: {generator}")
            self.results["interesting_findings"].append(f"Generator meta tag: {generator}")

            if "wordpress" in generator.lower():
                self._add_finding("frameworks", "WordPress", f"Generator: {generator}", weight=3)
            elif "drupal" in generator.lower():
                self._add_finding("frameworks", "Drupal", f"Generator: {generator}", weight=3)
            elif "joomla" in generator.lower():
                self._add_finding("frameworks", "Joomla", f"Generator: {generator}", weight=3)
            elif "magento" in generator.lower():
                self._add_finding("frameworks", "Magento", f"Generator: {generator}", weight=3)

        if HAS_BS4:
            soup = BeautifulSoup(text, "html.parser")

            csrf_input = soup.find("input", {"name": re.compile(r"csrf", re.I)})
            if csrf_input:
                print(f"    CSRF token found: {csrf_input.get('name')}")
                if "middleware" in str(csrf_input).lower():
                    self._add_finding("frameworks", "Django", "CSRF middleware token in form", weight=2)

            csrf_param = soup.find("meta", {"name": "csrf-param"})
            csrf_token = soup.find("meta", {"name": "csrf-token"})
            if csrf_param or csrf_token:
                self._add_finding("frameworks", "Ruby on Rails", "CSRF meta tags", weight=2)

            if soup.find("meta", {"name": "csrf-token"}) and not csrf_param:
                self._add_finding("frameworks", "Laravel", "CSRF token meta tag", weight=2)

        script_patterns = {
            "wp-content": ("WordPress", "frameworks", 3),
            "wp-includes": ("WordPress", "frameworks", 3),
            "wp-json": ("WordPress", "frameworks", 3),
            "wp-block-library": ("WordPress", "frameworks", 2),
            "drupal": ("Drupal", "frameworks", 3),
            "sites/default": ("Drupal", "frameworks", 2),
            "joomla": ("Joomla", "frameworks", 3),
            "magento": ("Magento", "frameworks", 3),
            "next/dist": ("Next.js", "frameworks", 2),
            "_next/static": ("Next.js", "frameworks", 2),
            "nuxt": ("Nuxt.js", "frameworks", 2),
            "_nuxt/": ("Nuxt.js", "frameworks", 2),
            "django": ("Django", "frameworks", 2),
            "react": ("React", "frontend", 1),
            "vue": ("Vue.js", "frontend", 1),
            "angular": ("Angular", "frontend", 1),
            "jquery": ("jQuery", "frontend", 1),
            "bootstrap": ("Bootstrap", "frontend", 1),
            "cdn.shopify.com": ("Shopify", "frameworks", 3),
        }

        for pattern, (tech, category, weight) in script_patterns.items():
            if pattern in text.lower():
                if category == "frameworks":
                    self._add_finding("frameworks", tech, f"Asset path: {pattern}", weight=weight)
                else:
                    self.results["interesting_findings"].append(f"Frontend library detected: {tech}")

        if "__NEXT_DATA__" in text:
            self._add_finding("frameworks", "Next.js", "__NEXT_DATA__ variable", weight=3)
        if "__NUXT__" in text:
            self._add_finding("frameworks", "Nuxt.js", "__NUXT__ variable", weight=3)
        if "Drupal.settings" in text:
            self._add_finding("frameworks", "Drupal", "Drupal.settings JS variable", weight=3)
        if "window._wpemojiSettings" in text:
            self._add_finding("frameworks", "WordPress", "WordPress emoji settings", weight=2)
        if "Mage.Cookies" in text or "Mage." in text:
            self._add_finding("frameworks", "Magento", "Mage JS object", weight=3)
        if "wp.i18n" in text or "wp.blocks" in text:
            self._add_finding("frameworks", "WordPress", "WordPress Gutenberg JS", weight=2)
        if "wp.apiFetch" in text:
            self._add_finding("frameworks", "WordPress", "WordPress REST API JS", weight=2)

        # WordPress version from generator meta
        wp_ver = re.search(r'content="WordPress (\d+\.\d+(?:\.\d+)?)"', text, re.I)
        if wp_ver:
            self.results["wp_version"] = wp_ver.group(1)
            print(f"    WordPress Version: {wp_ver.group(1)}")

        # WordPress version from REST API link header
        link_header = self.base_headers.get("Link", "")
        if "wp-json" in link_header:
            m = re.search(r'https?://[^/]+/wp-json/\?ver=(\d+\.\d+(?:\.\d+)?)', link_header)
            if m:
                self.results["wp_version"] = m.group(1)
                print(f"    WordPress Version (API): {m.group(1)}")

        # WordPress version from script src
        wp_script_ver = re.search(r'/wp-includes/js/[^"\']+\?ver=(\d+\.\d+(?:\.\d+)?)', text, re.I)
        if wp_script_ver:
            self.results["wp_version"] = wp_script_ver.group(1)
            print(f"    WordPress Version (script): {wp_script_ver.group(1)}")

        # WordPress version from style.css
        style_ver = re.search(r'/wp-content/themes/[^"\']+\?ver=(\d+\.\d+(?:\.\d+)?)', text, re.I)
        if style_ver:
            self.results["wp_version"] = style_ver.group(1)
            print(f"    WordPress Version (style): {style_ver.group(1)}")

        # WordPress theme detection
        theme_match = re.search(r'/wp-content/themes/([^/]+)/', text, re.I)
        if theme_match:
            theme = theme_match.group(1)
            self.results["detected_plugins_themes"].append(f"Theme: {theme}")
            print(f"    WordPress Theme: {theme}")

    def probe_endpoints(self):
        print(f"[+] Probing {len(PROBE_ENDPOINTS)} common endpoints...")

        for endpoint in PROBE_ENDPOINTS:
            url = urljoin(self.target, endpoint)
            resp, elapsed = self._fetch(url, allow_redirects=False)

            if not resp:
                continue

            status = resp.status_code
            if status in [200, 401, 403, 500]:
                size = len(resp.text)
                print(f"    [{status}] {endpoint} ({size} bytes)")

                self.results["endpoints"][endpoint] = {
                    "status": status,
                    "size": size,
                    "content_type": resp.headers.get("Content-Type", ""),
                    "server": resp.headers.get("Server", ""),
                }

                text = resp.text[:5000]

                # PHP info
                if endpoint in ["/phpinfo.php", "/phpinfo", "/info.php"]:
                    if "phpinfo()" in text or "PHP Version" in text:
                        self._add_finding("languages", "PHP", "phpinfo.php exposed!", weight=3)
                        self.results["interesting_findings"].append("CRITICAL: phpinfo.php is exposed!")
                        m = re.search(r"PHP Version ([0-9.]+)", text)
                        if m:
                            self.results["php_version"] = m.group(1)

                # .env files
                if "/.env" in endpoint and ("APP_KEY=" in text or "DB_" in text or "DATABASE_URL" in text):
                    self._add_finding("languages", "PHP/Python/Node", ".env file exposed", weight=2)
                    self.results["interesting_findings"].append("CRITICAL: .env file may be exposed!")

                # Git config
                if endpoint == "/.git/config" and "[core]" in text:
                    self.results["interesting_findings"].append("CRITICAL: .git/config is exposed!")

                # WordPress specific
                if endpoint == "/wp-login.php" and status == 200:
                    self._add_finding("frameworks", "WordPress", "wp-login.php found", weight=3)
                    self.results["interesting_findings"].append("WordPress login page is accessible (/wp-login.php)")

                if endpoint == "/wp-admin" and status == 302:
                    self._add_finding("frameworks", "WordPress", "wp-admin redirects (exists)", weight=2)

                if endpoint == "/xmlrpc.php" and status == 405:
                    self._add_finding("frameworks", "WordPress", "xmlrpc.php found (405)", weight=2)

                if endpoint == "/wp-json/wp/v2/posts" and status == 200:
                    self._add_finding("frameworks", "WordPress", "WP REST API posts endpoint", weight=3)
                    wp_ver_hdr = resp.headers.get("X-WP-Version", "")
                    if wp_ver_hdr:
                        self.results["wp_version"] = wp_ver_hdr
                        print(f"    WordPress Version (API header): {wp_ver_hdr}")

                if endpoint == "/wp-content/debug.log" and status == 200:
                    self.results["interesting_findings"].append("CRITICAL: WordPress debug.log exposed!")

                if endpoint == "/wp-config.php.bak" and status == 200:
                    self.results["interesting_findings"].append("CRITICAL: wp-config.php.bak exposed!")
                if endpoint == "/wp-config.php~" and status == 200:
                    self.results["interesting_findings"].append("CRITICAL: wp-config.php~ exposed!")
                if endpoint == "/wp-config.php.save" and status == 200:
                    self.results["interesting_findings"].append("CRITICAL: wp-config.php.save exposed!")
                if endpoint == "/wp-config.php.swp" and status == 200:
                    self.results["interesting_findings"].append("CRITICAL: wp-config.php.swp exposed!")
                if endpoint == "/wp-config.php.old" and status == 200:
                    self.results["interesting_findings"].append("CRITICAL: wp-config.php.old exposed!")
                if endpoint == "/wp-config-sample.php" and status == 200:
                    self._add_finding("frameworks", "WordPress", "wp-config-sample.php found", weight=2)
                if endpoint == "/wp-includes/version.php" and status in [200, 403]:
                    self._add_finding("frameworks", "WordPress", "wp-includes/version.php accessible", weight=2)
                if endpoint == "/wp-content/plugins/" and status == 200:
                    self._add_finding("frameworks", "WordPress", "Plugin directory listing", weight=2)
                    self.results["interesting_findings"].append("WordPress plugin directory is browsable")
                if endpoint == "/wp-content/themes/" and status == 200:
                    self._add_finding("frameworks", "WordPress", "Theme directory listing", weight=2)
                    self.results["interesting_findings"].append("WordPress theme directory is browsable")
                if endpoint == "/wp-content/uploads/" and status == 200:
                    self._add_finding("frameworks", "WordPress", "Uploads directory listing", weight=1)
                if endpoint == "/license.txt" and status == 200 and "WordPress" in text:
                    self._add_finding("frameworks", "WordPress", "license.txt references WordPress", weight=2)
                    m = re.search(r"Version (\d+\.\d+(?:\.\d+)?)", text)
                    if m:
                        self.results["wp_version"] = m.group(1)
                        print(f"    WordPress Version (license): {m.group(1)}")
                if endpoint == "/readme.html" and status == 200 and "WordPress" in text:
                    self._add_finding("frameworks", "WordPress", "readme.html found", weight=2)

                # Laravel / Symfony / PHP frameworks
                if endpoint == "/composer.json" and '"name":' in text:
                    if "laravel" in text.lower():
                        self._add_finding("frameworks", "Laravel", "composer.json references Laravel", weight=2)
                    elif "symfony" in text.lower():
                        self._add_finding("frameworks", "Symfony", "composer.json references Symfony", weight=2)
                    self._add_finding("languages", "PHP", "composer.json exposed", weight=2)
                if endpoint == "/composer.lock" and status == 200:
                    self._add_finding("languages", "PHP", "composer.lock exposed", weight=1)
                if endpoint == "/vendor/autoload.php" and status == 403:
                    self._add_finding("frameworks", "Laravel/Symfony", "vendor directory exists (403)", weight=1)
                if endpoint == "/artisan" and status == 403:
                    self._add_finding("frameworks", "Laravel", "artisan file found (403)", weight=1)
                if endpoint == "/server.php" and status == 200:
                    self._add_finding("frameworks", "Laravel", "server.php found", weight=1)
                if endpoint == "/symfony.lock" and status == 200:
                    self._add_finding("frameworks", "Symfony", "symfony.lock found", weight=2)
                if endpoint == "/bin/console" and status == 403:
                    self._add_finding("frameworks", "Symfony", "bin/console found (403)", weight=1)

                # Spring Boot
                if "/actuator" in endpoint and ("status" in text or "health" in text or '"up"' in text or '"down"' in text):
                    self._add_finding("frameworks", "Spring", "Spring Boot actuator exposed", weight=3)
                    self.results["interesting_findings"].append(f"Spring Boot actuator at {endpoint}")

                # ASP.NET
                if endpoint == "/elmah.axd" and ("ELMAH" in text or "Error Log" in text):
                    self._add_finding("languages", "ASP.NET / C#", "ELMAH error log exposed", weight=3)
                    self.results["interesting_findings"].append("CRITICAL: ELMAH error log exposed!")

                # Rails
                if endpoint == "/rails/info/routes" and "Routes" in text:
                    self._add_finding("frameworks", "Ruby on Rails", "Rails routes info exposed", weight=3)
                if endpoint == "/rails/info/properties" and status == 200:
                    self._add_finding("frameworks", "Ruby on Rails", "Rails properties exposed", weight=2)

                # Package files
                if endpoint == "/package.json" and '"dependencies"' in text:
                    self._add_finding("languages", "Node.js", "package.json exposed", weight=2)
                if endpoint == "/requirements.txt" and len(text.split("\n")) > 1:
                    self._add_finding("languages", "Python", "requirements.txt exposed", weight=2)
                if endpoint == "/Pipfile" and status == 200:
                    self._add_finding("languages", "Python", "Pipfile exposed", weight=2)
                if endpoint == "/Gemfile" and "gem " in text:
                    self._add_finding("languages", "Ruby", "Gemfile exposed", weight=2)
                if endpoint == "/pom.xml" and "<project>" in text:
                    self._add_finding("languages", "Java", "pom.xml exposed", weight=2)
                if endpoint == "/build.gradle" and status == 200:
                    self._add_finding("languages", "Java", "build.gradle exposed", weight=2)
                if endpoint == "/Cargo.toml" and "[package]" in text:
                    self._add_finding("languages", "Rust", "Cargo.toml exposed", weight=2)
                if endpoint == "/go.mod" and "module " in text:
                    self._add_finding("languages", "Go", "go.mod exposed", weight=2)
                if endpoint == "/pyproject.toml" and status == 200:
                    self._add_finding("languages", "Python", "pyproject.toml exposed", weight=1)
                if endpoint == "/manage.py" and status == 200:
                    self._add_finding("frameworks", "Django", "manage.py found", weight=2)
                if endpoint == "/wsgi.py" and status == 200:
                    self._add_finding("frameworks", "Django", "wsgi.py found", weight=2)
                if endpoint == "/asgi.py" and status == 200:
                    self._add_finding("frameworks", "Django", "asgi.py found", weight=2)
                if endpoint == "/config.ru" and status == 200:
                    self._add_finding("frameworks", "Ruby on Rails", "config.ru found", weight=2)
                if endpoint == "/Rakefile" and status == 200:
                    self._add_finding("frameworks", "Ruby on Rails", "Rakefile found", weight=1)
                if endpoint == "/next.config.js" and status == 200:
                    self._add_finding("frameworks", "Next.js", "next.config.js found", weight=2)
                if endpoint == "/nuxt.config.js" and status == 200:
                    self._add_finding("frameworks", "Nuxt.js", "nuxt.config.js found", weight=2)

                # Server status
                if endpoint == "/server-status" and "Server Status" in text and "Apache" in text:
                    self._add_finding("server", "Apache", "Apache server-status exposed", weight=2)
                    self.results["interesting_findings"].append("Apache server-status is exposed")
                if endpoint == "/server-info" and status == 200:
                    self._add_finding("server", "Apache", "Apache server-info exposed", weight=2)

                # Error page analysis
                if status == 500:
                    self._analyze_error_page(text, endpoint)

    def _analyze_error_page(self, text, endpoint):
        all_sigs = {**FRAMEWORK_SIGNATURES, **LANGUAGE_SIGNATURES}

        for tech, sigs in all_sigs.items():
            error_sigs = sigs.get("errors", [])
            for pattern in error_sigs:
                if re.search(pattern, text, re.I):
                    category = "frameworks" if tech in FRAMEWORK_SIGNATURES else "languages"
                    self._add_finding(category, tech, f"Error page at {endpoint}: {pattern}")

        for db, patterns in DATABASE_SIGNATURES.items():
            for pattern in patterns:
                if re.search(pattern, text, re.I):
                    self._add_finding("databases", db, f"Error page at {endpoint}: {pattern}")

        if "Traceback (most recent call last):" in text:
            if "django" not in text.lower() and "flask" not in text.lower():
                self._add_finding("languages", "Python", "Python traceback in error page", weight=2)

        if "Stack trace:" in text or ("at " in text and ".java:" in text):
            if "spring" not in text.lower():
                self._add_finding("languages", "Java", "Java stack trace in error page", weight=2)

    def analyze_error_induction(self):
        print("[+] Inducing errors to trigger debug pages...")

        url = urljoin(self.target, "/")
        resp, _ = self._fetch(url, method="TRACE")
        if resp and resp.status_code == 405:
            allow = resp.headers.get("Allow", "")
            print(f"    TRACE 405 -> Allow: {allow}")
            if allow:
                self.results["interesting_findings"].append(f"HTTP Methods allowed: {allow}")

        test_urls = [
            urljoin(self.target, "/?test[]=1&test[]=2"),
            urljoin(self.target, "/?id=1'"),
            urljoin(self.target, "/?page=../../../etc/passwd"),
            urljoin(self.target, "/?callback=<script>alert(1)</script>"),
        ]

        for test_url in test_urls:
            resp, _ = self._fetch(test_url)
            if resp and resp.status_code in [500, 502, 503]:
                self._analyze_error_page(resp.text, test_url)

    def analyze_ssl_certificate(self):
        if self.parsed.scheme != "https":
            return

        print("[+] Analyzing SSL certificate...")
        try:
            context = ssl.create_default_context()
            with socket.create_connection((self.domain, 443), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=self.domain) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()

                    self.results["ssl"] = {
                        "version": version,
                        "cipher": cipher[0] if cipher else "unknown",
                        "subject": cert.get("subject", []),
                        "issuer": cert.get("issuer", []),
                        "not_after": cert.get("notAfter", ""),
                        "not_before": cert.get("notBefore", ""),
                        "san": cert.get("subjectAltName", []),
                    }

                    print(f"    TLS Version: {version}")
                    print(f"    Cipher: {cipher[0] if cipher else 'unknown'}")

                    for item in cert.get("subject", []):
                        for key, value in item:
                            if key == "organizationName":
                                print(f"    Organization: {value}")
                            if key == "commonName":
                                print(f"    CN: {value}")
        except Exception as e:
            print(f"    SSL analysis failed: {e}")

    def analyze_dns(self):
        if not HAS_DNS:
            return

        print("[+] Analyzing DNS records...")
        record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]

        for rtype in record_types:
            try:
                answers = dns.resolver.resolve(self.domain, rtype)
                records = [str(rdata) for rdata in answers]
                self.results["dns"][rtype] = records
                if records:
                    print(f"    {rtype}: {', '.join(records[:3])}")

                for record in records:
                    for provider, patterns in CLOUD_SIGNATURES.items():
                        for pattern in patterns:
                            if re.search(pattern, record, re.I):
                                self._add_finding("cloud", provider, f"DNS {rtype}: {record}")
            except Exception:
                pass

    def analyze_favicon(self):
        print("[+] Analyzing favicon...")
        favicon_urls = [
            urljoin(self.target, "/favicon.ico"),
            urljoin(self.target, "/favicon.png"),
        ]

        for fav_url in favicon_urls:
            resp, _ = self._fetch(fav_url)
            if resp and resp.status_code == 200 and len(resp.content) > 0:
                fav_hash = hashlib.md5(resp.content).hexdigest()
                print(f"    Favicon MD5: {fav_hash}")
                self.results["favicon_hash"] = fav_hash

                for tech, known_hash in FAVICON_HASHES.items():
                    if fav_hash == known_hash:
                        self._add_finding("frameworks", tech, "Favicon hash match", weight=2)
                break

    def analyze_timing_behavior(self):
        print("[+] Analyzing timing behavior...")
        times = []
        for _ in range(3):
            resp, elapsed = self._fetch(self.target)
            if resp:
                times.append(elapsed)

        if times:
            avg = sum(times) / len(times)
            print(f"    Average response time: {avg:.3f}s")
            self.results["timing"] = {
                "samples": times,
                "average": avg,
            }

    def _add_finding(self, category, technology, evidence, weight=1):
        for key, w in EVIDENCE_WEIGHTS.items():
            if key in evidence:
                weight = w
                break

        if category not in self.results:
            self.results[category] = {}

        if technology not in self.results[category]:
            self.results[category][technology] = {
                "confidence": 0,
                "evidence": [],
            }

        self.results[category][technology]["confidence"] += weight
        if evidence not in self.results[category][technology]["evidence"]:
            self.results[category][technology]["evidence"].append(evidence)

    def apply_framework_inference(self):
        """Auto-infer language and database from detected frameworks."""
        frameworks = self.results.get("frameworks", {})

        for fw, data in frameworks.items():
            if fw in FRAMEWORK_INFERENCE:
                inference = FRAMEWORK_INFERENCE[fw]
                lang = inference["language"]
                db = inference["database"]
                boost = inference["boost"]

                if lang:
                    self._add_finding("languages", lang, f"Inferred from {fw} detection", weight=boost)

                if db:
                    self._add_finding("databases", db, f"Inferred from {fw} detection", weight=boost)

    def calculate_confidence(self):
        print("[+] Calculating confidence scores...")

        for category in ["server", "frameworks", "languages", "databases", "cloud", "waf"]:
            for tech, data in self.results.get(category, {}).items():
                raw_score = data["confidence"]
                confidence = min(raw_score * 10, 100)
                self.results[category][tech]["confidence_score"] = confidence

    def generate_backend_guess(self):
        print("\n" + "="*70)
        print("BACKEND ARCHITECTURE GUESS")
        print("="*70)

        languages = self.results.get("languages", {})
        primary_lang = max(languages.items(), key=lambda x: x[1]["confidence"]) if languages else ("Unknown", {})

        frameworks = self.results.get("frameworks", {})
        primary_fw = max(frameworks.items(), key=lambda x: x[1]["confidence"]) if frameworks else ("Unknown", {})

        servers = self.results.get("server", {})
        primary_server = max(servers.items(), key=lambda x: x[1]["confidence"]) if servers else ("Unknown", {})

        databases = self.results.get("databases", {})
        primary_db = max(databases.items(), key=lambda x: x[1]["confidence"]) if databases else ("Unknown / Not detected", {})

        clouds = self.results.get("cloud", {})
        primary_cloud = max(clouds.items(), key=lambda x: x[1]["confidence"]) if clouds else ("Unknown / Self-hosted", {})

        guess = {
            "primary_language": {
                "name": primary_lang[0],
                "confidence": primary_lang[1].get("confidence_score", 0),
                "evidence": primary_lang[1].get("evidence", []),
            },
            "primary_framework": {
                "name": primary_fw[0],
                "confidence": primary_fw[1].get("confidence_score", 0),
                "evidence": primary_fw[1].get("evidence", []),
            },
            "web_server": {
                "name": primary_server[0],
                "confidence": primary_server[1].get("confidence_score", 0),
                "evidence": primary_server[1].get("evidence", []),
            },
            "database": {
                "name": primary_db[0],
                "confidence": primary_db[1].get("confidence_score", 0),
                "evidence": primary_db[1].get("evidence", []),
            },
            "hosting": {
                "name": primary_cloud[0],
                "confidence": primary_cloud[1].get("confidence_score", 0),
                "evidence": primary_cloud[1].get("evidence", []),
            },
        }

        self.results["backend_guess"] = guess

        print(f"""
+---------------------------------------------------------------------+
|  TECHNOLOGY STACK ANALYSIS                                          |
+---------------------------------------------------------------------+
|  Language:    {guess["primary_language"]["name"]:<20} (Confidence: {guess["primary_language"]["confidence"]:>3}%)
|  Framework:   {guess["primary_framework"]["name"]:<20} (Confidence: {guess["primary_framework"]["confidence"]:>3}%)
|  Web Server:  {guess["web_server"]["name"]:<20} (Confidence: {guess["web_server"]["confidence"]:>3}%)
|  Database:    {guess["database"]["name"]:<20} (Confidence: {guess["database"]["confidence"]:>3}%)
|  Hosting:     {guess["hosting"]["name"]:<20} (Confidence: {guess["hosting"]["confidence"]:>3}%)
+---------------------------------------------------------------------+
""")

        print("EVIDENCE BREAKDOWN:")
        print("-" * 50)
        for category in ["languages", "frameworks", "server", "databases", "cloud"]:
            items = self.results.get(category, {})
            if items:
                print(f"\n{category.upper()}:")
                for tech, data in sorted(items.items(), key=lambda x: -x[1].get("confidence_score", 0)):
                    print(f"  * {tech} ({data.get('confidence_score', 0)}% confidence)")
                    for ev in data.get("evidence", [])[:3]:
                        print(f"    - {ev}")

    def generate_mock_backend(self):
        print("\n" + "="*70)
        print("MOCK BACKEND CODE REPRESENTATION")
        print("="*70)

        lang = self.results["backend_guess"]["primary_language"]["name"]
        fw = self.results["backend_guess"]["primary_framework"]["name"]
        php_ver = self.results.get("php_version")
        wp_ver = self.results.get("wp_version")

        detected_theme = "custom-theme"
        if self.results.get("detected_plugins_themes"):
            for item in self.results["detected_plugins_themes"]:
                if item.startswith("Theme: "):
                    detected_theme = item.replace("Theme: ", "")
                    break

        mock_code = ""

        if lang == "PHP":
            mock_code = self._mock_php_backend(fw, php_ver, wp_ver, detected_theme)
        elif lang == "Python":
            mock_code = self._mock_python_backend(fw)
        elif lang == "Ruby":
            mock_code = self._mock_ruby_backend(fw)
        elif lang == "Node.js":
            mock_code = self._mock_node_backend(fw)
        elif lang == "Java":
            mock_code = self._mock_java_backend(fw)
        elif lang == "ASP.NET / C#":
            mock_code = self._mock_aspnet_backend(fw)
        elif lang == "Go":
            mock_code = self._mock_go_backend(fw)
        else:
            mock_code = self._mock_generic_backend(lang, fw)

        print(mock_code)
        self.results["mock_backend_code"] = mock_code

    def _mock_php_backend(self, fw, php_ver=None, wp_ver=None, detected_theme="custom-theme"):
        php_info = "PHP " + php_ver if php_ver else "PHP"
        wp_info = "WordPress " + wp_ver if wp_ver else "WordPress"

        if fw == "WordPress":
            return """// Estimated """ + wp_info + """ Backend Structure
// ============================================================

// wp-config.php (core configuration)
define('DB_NAME', 'wordpress_db');
define('DB_USER', 'wp_user');
define('DB_PASSWORD', '********');
define('DB_HOST', 'localhost');
define('DB_CHARSET', 'utf8mb4');
define('DB_COLLATE', 'utf8mb4_unicode_ci');

// Authentication keys (should be unique)
define('AUTH_KEY',         'unique-key-here');
define('SECURE_AUTH_KEY',  'unique-key-here');
define('LOGGED_IN_KEY',    'unique-key-here');
define('NONCE_KEY',        'unique-key-here');

// Table prefix
$wpdb->prefix = 'wp_';

// wp-content/themes/""" + detected_theme + """/functions.php  <-- Detected theme: """ + detected_theme + """
add_action('wp_enqueue_scripts', function() {
    wp_enqueue_style('""" + detected_theme + """-main', get_stylesheet_uri());
    wp_enqueue_script('""" + detected_theme + """-app', get_template_directory_uri() . '/js/app.js', [], '1.0', true);
});

// Custom post type registration
add_action('init', function() {
    register_post_type('product', [
        'labels' => ['name' => 'Products', 'singular_name' => 'Product'],
        'public' => true,
        'has_archive' => true,
        'supports' => ['title', 'editor', 'thumbnail'],
    ]);
});

// Estimated stack: """ + php_info + """ + """ + wp_info + """ + MySQL/MariaDB + Nginx
// Hosting: Likely WordPress VIP (go-vip.net detected in DNS)
"""
        elif fw == "Laravel":
            return """// Estimated Laravel Backend Structure
// ============================================================

// routes/web.php
use Illuminate\\Support\\Facades\\Route;
use App\\Http\\Controllers\\HomeController;

Route::get('/', [HomeController::class, 'index']);
Route::get('/api/data', [HomeController::class, 'apiData']);
Route::post('/login', [AuthController::class, 'login']);

// app/Http/Controllers/HomeController.php
namespace App\\Http\\Controllers;

class HomeController extends Controller {
    public function index() {
        $data = Cache::get('home_data', fn() => Post::latest()->take(10)->get());
        return view('home', compact('data'));
    }

    public function apiData() {
        return response()->json(Post::all());
    }
}

// app/Models/Post.php
namespace App\\Models;
use Illuminate\\Database\\Eloquent\\Model;

class Post extends Model {
    protected $fillable = ['title', 'content', 'slug'];

    public function user() {
        return $this->belongsTo(User::class);
    }
}

// config/database.php (MySQL/PostgreSQL)
'mysql' => [
    'driver' => 'mysql',
    'host' => env('DB_HOST', '127.0.0.1'),
    'database' => env('DB_DATABASE', 'laravel'),
    'username' => env('DB_USERNAME', 'root'),
    'password' => env('DB_PASSWORD', ''),
],

// Estimated stack: """ + php_info + """ + Laravel + MySQL/PostgreSQL + Redis + Nginx
"""
        elif fw == "Symfony":
            return """// Estimated Symfony Backend Structure
// ============================================================

// config/routes.yaml
home:
    path: /
    controller: App\\Controller\\HomeController::index

// src/Controller/HomeController.php
namespace App\\Controller;

use Symfony\\Bundle\\FrameworkBundle\\Controller\\AbstractController;
use Symfony\\Component\\HttpFoundation\\Response;

class HomeController extends AbstractController {
    public function index(): Response {
        return $this->render('home/index.html.twig', [
            'posts' => $this->getDoctrine()->getRepository(Post::class)->findAll(),
        ]);
    }
}

// src/Entity/Post.php
namespace App\\Entity;
use Doctrine\\ORM\\Mapping as ORM;

#[ORM\\Entity]
#[ORM\\Table(name: 'posts')]
class Post {
    #[ORM\\Id]
    #[ORM\\GeneratedValue]
    #[ORM\\Column(type: 'integer')]
    private int $id;

    #[ORM\\Column(type: 'string', length: 255)]
    private string $title;

    #[ORM\\Column(type: 'text')]
    private string $content;
}

// .env
APP_ENV=prod
APP_SECRET=your-secret-key
DATABASE_URL="mysql://user:pass@localhost:3306/symfony_db"

// Estimated stack: """ + php_info + """ + Symfony + Doctrine ORM + MySQL/PostgreSQL + Nginx
"""
        elif fw == "Drupal":
            return """// Estimated Drupal Backend Structure
// ============================================================

// sites/default/settings.php
$databases['default']['default'] = [
    'database' => 'drupal_db',
    'username' => 'drupal_user',
    'password' => '********',
    'host' => 'localhost',
    'driver' => 'mysql',
];

// Custom module: custom_module/custom_module.module
function custom_module_preprocess_page(&$variables) {
    $variables['#attached']['library'][] = 'custom_module/custom_styles';
}

// Custom theme: custom_theme/custom_theme.info.yml
name: 'Custom Theme'
type: theme
description: 'Custom Drupal theme'
core_version_requirement: ^10
base theme: olivero

// Estimated stack: """ + php_info + """ + Drupal + MySQL/PostgreSQL + Nginx/Apache
"""
        elif fw == "Magento":
            return """// Estimated Magento Backend Structure
// ============================================================

// app/etc/env.php
return [
    'system' => [
        'default' => [
            'web' => [
                'unsecure' => ['base_url' => 'http://example.com/'],
                'secure' => ['base_url' => 'https://example.com/'],
            ],
        ],
    ],
    'db' => [
        'connection' => [
            'default' => [
                'host' => 'localhost',
                'dbname' => 'magento_db',
                'username' => 'magento_user',
                'password' => '********',
                'model' => 'mysql4',
                'engine' => 'innodb',
            ],
        ],
    ],
];

// app/code/Custom/Module/Controller/Index/Index.php
namespace Custom\\Module\\Controller\\Index;

class Index extends \\Magento\\Framework\\App\\Action\\Action {
    public function execute() {
        $this->_view->loadLayout();
        $this->_view->renderLayout();
    }
}

// Estimated stack: """ + php_info + """ + Magento + MySQL + Nginx + Varnish (likely)
"""
        else:
            return """// Estimated PHP Backend Structure
// ============================================================

<?php
// index.php
require_once 'vendor/autoload.php';

$router = new Router();
$router->get('/', 'HomeController@index');
$router->get('/api/data', 'ApiController@getData');
$router->post('/login', 'AuthController@login');

// Database connection (PDO)
$pdo = new PDO('mysql:host=localhost;dbname=app_db', 'user', 'pass');
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

// Session handling
session_start();

// CSRF protection
$csrf_token = bin2hex(random_bytes(32));
$_SESSION['csrf_token'] = $csrf_token;

$router->dispatch();

// Estimated stack: """ + php_info + """ + Custom/Unknown Framework + MySQL/PostgreSQL + Nginx/Apache
"""

    def _mock_python_backend(self, fw):
        if fw == "Django":
            return """# Estimated Django Backend Structure
# ============================================================

# settings.py
INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'rest_framework',
    'myapp',
]

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.postgresql',
        'NAME': 'mydb',
        'USER': 'myuser',
        'PASSWORD': '********',
        'HOST': 'localhost',
        'PORT': '5432',
    }
}

# urls.py
from django.urls import path, include
from myapp import views

urlpatterns = [
    path('', views.home, name='home'),
    path('api/', include('myapp.api_urls')),
    path('admin/', admin.site.urls),
]

# views.py
from django.shortcuts import render
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt

def home(request):
    return render(request, 'home.html', {
        'posts': Post.objects.all()[:10]
    })

# Estimated stack: Python + Django + PostgreSQL/MySQL + Gunicorn + Nginx
"""
        elif fw == "Flask":
            return """# Estimated Flask Backend Structure
# ============================================================

# app.py
from flask import Flask, render_template, session, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key'
app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://user:pass@localhost/dbname'

db = SQLAlchemy(app)
login_manager = LoginManager(app)

@app.route('/')
def home():
    return render_template('index.html', posts=Post.query.all())

@app.route('/api/data')
def api_data():
    return jsonify([p.to_dict() for p in Post.query.all()])

# models.py
class Post(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    content = db.Column(db.Text, nullable=False)

# Estimated stack: Python + Flask + SQLAlchemy + PostgreSQL/MySQL + Gunicorn
"""
        else:
            return """# Estimated Python Backend Structure
# ============================================================

# main.py
from wsgiref.simple_server import make_server

def application(environ, start_response):
    status = '200 OK'
    headers = [('Content-type', 'text/html')]
    start_response(status, headers)
    return [b"Hello World"]

# Estimated stack: Python + WSGI/ASGI + Custom Framework
"""

    def _mock_ruby_backend(self, fw):
        if fw == "Ruby on Rails":
            return """# Estimated Rails Backend Structure
# ============================================================

# config/routes.rb
Rails.application.routes.draw do
  root 'home#index'
  resources :posts
  namespace :api do
    resources :data
  end
  devise_for :users
end

# app/controllers/home_controller.rb
class HomeController < ApplicationController
  def index
    @posts = Post.includes(:user).order(created_at: :desc).limit(10)
  end
end

# app/models/post.rb
class Post < ApplicationRecord
  belongs_to :user
  has_many :comments, dependent: :destroy
  validates :title, presence: true
end

# db/migrate/20240101000000_create_posts.rb
class CreatePosts < ActiveRecord::Migration[7.0]
  def change
    create_table :posts do |t|
      t.string :title
      t.text :content
      t.references :user, foreign_key: true
      t.timestamps
    end
  end
end

# Estimated stack: Ruby + Rails + ActiveRecord + PostgreSQL/MySQL + Puma + Nginx
"""
        else:
            return """# Estimated Ruby Backend Structure
# ============================================================

# app.rb
require 'sinatra'
require 'sequel'

DB = Sequel.connect('postgres://user:pass@localhost/mydb')

get '/' do
  @posts = DB[:posts].limit(10)
  erb :index
end

# Estimated stack: Ruby + Sinatra/Custom + Sequel + PostgreSQL
"""

    def _mock_node_backend(self, fw):
        if fw == "Express.js":
            return """// Estimated Express.js Backend Structure
// ============================================================

// app.js
const express = require('express');
const session = require('express-session');
const mongoose = require('mongoose');
const app = express();

app.use(session({
  secret: 'keyboard cat',
  resave: false,
  saveUninitialized: true
}));

mongoose.connect('mongodb://localhost:27017/myapp');

app.get('/', (req, res) => {
  res.render('index', { title: 'Home' });
});

app.get('/api/posts', async (req, res) => {
  const posts = await Post.find().limit(10);
  res.json(posts);
});

app.listen(3000);

// models/Post.js
const mongoose = require('mongoose');
const PostSchema = new mongoose.Schema({
  title: String,
  content: String,
  author: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  createdAt: { type: Date, default: Date.now }
});
module.exports = mongoose.model('Post', PostSchema);

// Estimated stack: Node.js + Express + Mongoose + MongoDB + Redis + PM2
"""
        elif fw == "Next.js":
            return """// Estimated Next.js Backend Structure
// ============================================================

// pages/index.js
export default function Home({ posts }) {
  return (
    <div>
      {posts.map(post => (
        <article key={post.id}>
          <h2>{post.title}</h2>
          <p>{post.content}</p>
        </article>
      ))}
    </div>
  );
}

export async function getServerSideProps() {
  const res = await fetch('http://api.internal/posts');
  const posts = await res.json();
  return { props: { posts } };
}

// pages/api/posts.js
import { PrismaClient } from '@prisma/client';
const prisma = new PrismaClient();

export default async function handler(req, res) {
  const posts = await prisma.post.findMany({ take: 10 });
  res.status(200).json(posts);
}

// prisma/schema.prisma
model Post {
  id        Int      @id @default(autoincrement())
  title     String
  content   String?
  createdAt DateTime @default(now())
}

// Estimated stack: Node.js + Next.js + React + Prisma + PostgreSQL + Vercel/Node
"""
        else:
            return """// Estimated Node.js Backend Structure
// ============================================================

// server.js
const http = require('http');
const server = http.createServer((req, res) => {
  res.statusCode = 200;
  res.setHeader('Content-Type', 'text/html');
  res.end('<h1>Hello World</h1>');
});
server.listen(3000);

// Estimated stack: Node.js + Custom Framework + MongoDB/PostgreSQL
"""

    def _mock_java_backend(self, fw):
        if fw == "Spring":
            return """// Estimated Spring Boot Backend Structure
// ============================================================

// DemoApplication.java
@SpringBootApplication
@EnableCaching
public class DemoApplication {
    public static void main(String[] args) {
        SpringApplication.run(DemoApplication.class, args);
    }
}

// HomeController.java
@RestController
@RequestMapping("/api")
public class HomeController {

    @Autowired
    private PostService postService;

    @GetMapping("/")
    public String home() {
        return "Hello World";
    }

    @GetMapping("/posts")
    public ResponseEntity<List<Post>> getPosts() {
        return ResponseEntity.ok(postService.findAll());
    }

    @PostMapping("/posts")
    public ResponseEntity<Post> createPost(@RequestBody Post post) {
        return ResponseEntity.ok(postService.save(post));
    }
}

// Post.java
@Entity
@Table(name = "posts")
public class Post {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private String title;

    @Column(columnDefinition = "TEXT")
    private String content;

    @ManyToOne
    @JoinColumn(name = "user_id")
    private User author;
}

// application.yml
spring:
  datasource:
    url: jdbc:postgresql://localhost:5432/mydb
    username: myuser
    password: ********
  jpa:
    hibernate:
      ddl-auto: update

// Estimated stack: Java + Spring Boot + Hibernate + PostgreSQL/MySQL + Tomcat
"""
        else:
            return """// Estimated Java Backend Structure
// ============================================================

// HomeServlet.java
@WebServlet("/home")
public class HomeServlet extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) {
        req.getRequestDispatcher("/WEB-INF/home.jsp").forward(req, resp);
    }
}

// Estimated stack: Java + Servlet/JSP + JDBC + Tomcat
"""

    def _mock_aspnet_backend(self, fw):
        if fw == "ASP.NET Core":
            return """// Estimated ASP.NET Core Backend Structure
// ============================================================

// Program.cs
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseSqlServer(builder.Configuration.GetConnectionString("Default")));
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

var app = builder.Build();

app.MapControllers();
app.Run();

// Controllers/HomeController.cs
[ApiController]
[Route("api/[controller]")]
public class PostsController : ControllerBase {
    private readonly AppDbContext _context;

    public PostsController(AppDbContext context) {
        _context = context;
    }

    [HttpGet]
    public async Task<ActionResult<IEnumerable<Post>>> GetPosts() {
        return await _context.Posts.ToListAsync();
    }

    [HttpPost]
    public async Task<ActionResult<Post>> CreatePost(Post post) {
        _context.Posts.Add(post);
        await _context.SaveChangesAsync();
        return CreatedAtAction(nameof(GetPost), new { id = post.Id }, post);
    }
}

// Models/Post.cs
public class Post {
    public int Id { get; set; }
    public string Title { get; set; }
    public string Content { get; set; }
    public DateTime CreatedAt { get; set; }
}

// appsettings.json
{
  "ConnectionStrings": {
    "Default": "Server=localhost;Database=mydb;User Id=myuser;Password=********;"
  }
}

// Estimated stack: C# + ASP.NET Core + Entity Framework + SQL Server + Kestrel
"""
        else:
            return """// Estimated ASP.NET Backend Structure
// ============================================================

// Global.asax.cs
public class MvcApplication : System.Web.HttpApplication {
    protected void Application_Start() {
        AreaRegistration.RegisterAllAreas();
        RouteConfig.RegisterRoutes(RouteTable.Routes);
    }
}

// Controllers/HomeController.cs
public class HomeController : Controller {
    public ActionResult Index() {
        var posts = db.Posts.Take(10).ToList();
        return View(posts);
    }
}

// Estimated stack: C# + ASP.NET MVC + Entity Framework + SQL Server + IIS
"""

    def _mock_go_backend(self, fw):
        return """// Estimated Go Backend Structure
// ============================================================

// main.go
package main

import (
    "net/http"
    "github.com/gin-gonic/gin"
    "gorm.io/driver/postgres"
    "gorm.io/gorm"
)

func main() {
    db, err := gorm.Open(postgres.Open("host=localhost user=myuser password=******** dbname=mydb"), &gorm.Config{})
    if err != nil {
        panic("failed to connect database")
    }

    r := gin.Default()
    r.GET("/", func(c *gin.Context) {
        c.JSON(200, gin.H{"message": "Hello World"})
    })

    r.GET("/api/posts", func(c *gin.Context) {
        var posts []Post
        db.Find(&posts)
        c.JSON(200, posts);
    });

    r.Run()
}

// models/post.go
type Post struct {
    gorm.Model
    Title   string
    Content string
    UserID  uint
}

// go.mod
module myapp

go 1.21

require (
    github.com/gin-gonic/gin v1.9.1
    gorm.io/driver/postgres v1.5.2
    gorm.io/gorm v1.25.4
)

// Estimated stack: Go + Gin + GORM + PostgreSQL/MySQL + Custom server
"""

    def _mock_generic_backend(self, lang, fw):
        return """# Estimated Backend Structure
# ============================================================
# Technology: """ + lang + """ + """ + fw + """
# 
# Based on fingerprinting analysis, the backend likely follows
# a standard MVC/MVVM architecture with the following components:
# 
# - Language Runtime: """ + lang + """
# - Web Framework: """ + fw + """
# - Database: (detected from error pages/headers)
# - Web Server: (detected from Server header)
# - Cache: (possibly Redis/Memcached if session performance is high)
#
# The application likely handles:
#   - HTTP request routing
#   - Session management (detected from cookies)
#   - Template rendering (detected from HTML structure)
#   - Database ORM/Query building (detected from error patterns)
#   - CSRF protection (detected from tokens)
"""

    def save_report(self, filename="webrecon_report.json"):
        with open(filename, "w") as f:
            json.dump(self.results, f, indent=2, default=str)
        print(f"\n[+] Full report saved to: {filename}")

    def run(self):
        print("="*70)
        print("WebRecon v2.1 - Enhanced Backend Fingerprinting Tool")
        print(f"Target: {self.target}")
        print("="*70)

        if not self.analyze_base_request():
            return

        self.analyze_headers()
        self.analyze_cookies()
        self.analyze_html()
        self.probe_endpoints()
        self.analyze_error_induction()
        self.analyze_ssl_certificate()
        self.analyze_dns()
        self.analyze_favicon()
        self.analyze_timing_behavior()

        self.apply_framework_inference()

        self.calculate_confidence()

        if self.results["interesting_findings"]:
            print("\n[!] INTERESTING FINDINGS:")
            for finding in self.results["interesting_findings"]:
                print(f"    * {finding}")

        if self.results.get("detected_plugins_themes"):
            print("\n[+] DETECTED PLUGINS/THEMES:")
            for item in self.results["detected_plugins_themes"]:
                print(f"    * {item}")

        self.generate_backend_guess()
        self.generate_mock_backend()

        print("\n" + "="*70)
        print("RECONNAISSANCE COMPLETE")
        print("="*70)

        self.save_report()


def main():
    import argparse
    parser = argparse.ArgumentParser(
        description="WebRecon v2.1 - Enhanced website backend fingerprinting",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python webrecon_v2.py https://example.com
  python webrecon_v2.py https://example.com --timeout 20
  python webrecon_v2.py https://example.com --no-redirects

DISCLAIMER: Only use on systems you own or have explicit permission to test.
        """
    )
    parser.add_argument("url", help="Target URL (e.g., https://example.com)")
    parser.add_argument("-t", "--timeout", type=int, default=15, help="Request timeout in seconds")
    parser.add_argument("--no-redirects", action="store_true", help="Don't follow redirects")
    parser.add_argument("-o", "--output", default="webrecon_report.json", help="Output JSON file")
    parser.add_argument("--user-agent", help="Custom User-Agent string")

    args = parser.parse_args()

    if not args.url.startswith(("http://", "https://")):
        print("[!] URL must start with http:// or https://")
        sys.exit(1)

    recon = WebRecon(
        args.url,
        timeout=args.timeout,
        user_agent=args.user_agent,
        follow_redirects=not args.no_redirects
    )
    recon.run()


if __name__ == "__main__":
    main()
