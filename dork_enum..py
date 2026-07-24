#!/usr/bin/env python3
"""
Dork Scanner - Enumerate exposed files via search engine dorking
Usage: python dork_scanner.py <target_domain>
Example: python dork_scanner.py example.com

Outputs discovered file URLs to stdout and optionally to a file.
No files are downloaded.
"""

import sys
import os
import re
import time
import argparse
import json
import requests
from urllib.parse import urlparse, unquote, quote
from pathlib import Path

requests.packages.urllib3.disable_warnings()

# Pre-built dork templates
DORKS = {
    "documents": [
        "site:{} filetype:pdf",
        "site:{} filetype:doc",
        "site:{} filetype:docx",
        "site:{} filetype:odt",
        "site:{} filetype:rtf",
        "site:{} filetype:tex",
    ],
    "spreadsheets": [
        "site:{} filetype:xls",
        "site:{} filetype:xlsx",
        "site:{} filetype:csv",
        "site:{} filetype:ods",
    ],
    "presentations": [
        "site:{} filetype:ppt",
        "site:{} filetype:pptx",
        "site:{} filetype:odp",
    ],
    "databases": [
        "site:{} filetype:sql",
        "site:{} filetype:db",
        "site:{} filetype:sqlite",
        "site:{} filetype:mdb",
        "site:{} ext:sql",
    ],
    "configs": [
        "site:{} filetype:xml",
        "site:{} filetype:conf",
        "site:{} filetype:config",
        "site:{} filetype:ini",
        "site:{} filetype:env",
        "site:{} filetype:yaml",
        "site:{} filetype:yml",
        "site:{} filetype:json",
    ],
    "backups": [
        "site:{} filetype:bak",
        "site:{} filetype:backup",
        "site:{} filetype:old",
        "site:{} filetype:swp",
        "site:{} filetype:tmp",
        "site:{} inurl:backup",
        "site:{} inurl:.git",
    ],
    "logs": [
        "site:{} filetype:log",
        "site:{} ext:log",
        "site:{} inurl:log",
    ],
    "archives": [
        "site:{} filetype:zip",
        "site:{} filetype:tar",
        "site:{} filetype:gz",
        "site:{} filetype:rar",
        "site:{} filetype:7z",
    ],
    "source_code": [
        "site:{} filetype:py",
        "site:{} filetype:php",
        "site:{} filetype:js",
        "site:{} filetype:java",
        "site:{} filetype:rb",
        "site:{} filetype:go",
        "site:{} filetype:c",
        "site:{} filetype:cpp",
        "site:{} ext:properties",
    ],
    "sensitive": [
        "site:{} intitle:index.of",
        "site:{} ext:txt inurl:robots",
        "site:{} inurl:admin",
        "site:{} inurl:login",
        "site:{} inurl:portal",
        "site:{} inurl:dashboard",
    ],
}


class DorkScanner:
    def __init__(self, target_domain, delay=2, timeout=30, proxy=None):
        self.target_domain = target_domain
        self.delay = delay
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            ),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "DNT": "1",
            "Connection": "keep-alive",
        })
        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}
        self.all_results = {}  # dork -> [urls]
        self.total_found = 0

    def _extract_google_urls(self, html, file_ext=None):
        """Extract target URLs from Google search result HTML."""
        urls = set()
        # Pattern 1: /url?q= redirects
        for match in re.findall(r'/url\?q=(https?://[^"&]+)', html):
            url = unquote(match)
            if self.target_domain in url:
                urls.add(url)
        # Pattern 2: direct hrefs
        for match in re.findall(r'href="(https?://[^"]+)"', html):
            url = unquote(match)
            if self.target_domain in url:
                urls.add(url)
        # Pattern 3: data-href or other attributes
        for match in re.findall(r'data-href="(https?://[^"]+)"', html):
            url = unquote(match)
            if self.target_domain in url:
                urls.add(url)
        # Filter by extension if specified
        if file_ext:
            urls = {u for u in urls if u.lower().endswith(file_ext.lower())}
        return urls

    def _extract_bing_urls(self, html, file_ext=None):
        """Extract target URLs from Bing search result HTML."""
        urls = set()
        for match in re.findall(r'href="(https?://[^"]+)"', html):
            url = unquote(match)
            if self.target_domain in url:
                urls.add(url)
        if file_ext:
            urls = {u for u in urls if u.lower().endswith(file_ext.lower())}
        return urls

    def search_google(self, dork, max_results=30):
        """Run a single dork against Google."""
        found = set()
        print("    [Google] Dork: {}".format(dork))
        for start in range(0, max_results, 10):
            params = {"q": dork, "start": start, "num": 10, "filter": "0"}
            try:
                resp = self.session.get(
                    "https://www.google.com/search",
                    params=params,
                    timeout=self.timeout
                )
                if resp.status_code != 200:
                    print("    [!] Google blocked or error: HTTP {}".format(resp.status_code))
                    break
                new_urls = self._extract_google_urls(resp.text)
                before = len(found)
                found.update(new_urls)
                after = len(found)
                if after > before:
                    print("    [+] {} new URLs (total: {})".format(after - before, after))
                if len(new_urls) == 0:
                    break
                time.sleep(self.delay + 1)
            except requests.RequestException as e:
                print("    [!] Request error: {}".format(e))
                break
        return found

    def search_bing(self, dork, max_results=30):
        """Run a single dork against Bing."""
        found = set()
        print("    [Bing] Dork: {}".format(dork))
        for first in range(1, max_results + 1, 10):
            params = {"q": dork, "first": first, "count": 10}
            try:
                resp = self.session.get(
                    "https://www.bing.com/search",
                    params=params,
                    timeout=self.timeout
                )
                if resp.status_code != 200:
                    break
                new_urls = self._extract_bing_urls(resp.text)
                before = len(found)
                found.update(new_urls)
                after = len(found)
                if after > before:
                    print("    [+] {} new URLs (total: {})".format(after - before, after))
                if len(new_urls) == 0:
                    break
                time.sleep(self.delay)
            except requests.RequestException as e:
                print("    [!] Request error: {}".format(e))
                break
        return found

    def run_dork(self, dork, engine="auto", max_results=30):
        """Run a dork on specified engine(s)."""
        results = set()
        if engine in ("auto", "google"):
            results.update(self.search_google(dork, max_results))
        if engine in ("auto", "bing"):
            results.update(self.search_bing(dork, max_results))
        return sorted(results)

    def run(self, categories=None, engine="auto", max_results=30, output_file=None):
        """Run all dorks and collect results."""
        print("=" * 70)
        print(" DORK SCANNER")
        print("=" * 70)
        print(" Target:   {}".format(self.target_domain))
        print(" Engine:   {}".format(engine))
        print(" Max/Pg:   {}".format(max_results))
        print(" Delay:    {}s".format(self.delay))
        print("=" * 70)
        print("")

        cats = categories if categories else list(DORKS.keys())
        grand_total = 0

        for cat in cats:
            if cat not in DORKS:
                print("[!] Unknown category: {}".format(cat))
                continue
            dorks = DORKS[cat]
            print("[{}] Testing {} dork(s)...".format(cat.upper(), len(dorks)))
            cat_urls = set()
            for dork_template in dorks:
                dork = dork_template.format(self.target_domain)
                urls = self.run_dork(dork, engine=engine, max_results=max_results)
                cat_urls.update(urls)
                if len(urls) > 0:
                    print("    [*] Dork returned {} URL(s)".format(len(urls)))
                time.sleep(self.delay)
            self.all_results[cat] = sorted(cat_urls)
            grand_total += len(cat_urls)
            print("  => Category total: {} unique URL(s)".format(len(cat_urls)))
            print("")

        self.total_found = grand_total
        print("=" * 70)
        print(" SCAN COMPLETE")
        print("=" * 70)
        print(" Total URLs discovered: {}".format(grand_total))
        print("=" * 70)
        print("")

        # Print results
        for cat, urls in self.all_results.items():
            if urls:
                print("--- {} ({}) ---".format(cat.upper(), len(urls)))
                for u in urls:
                    print(u)
                print("")

        # Save to file if requested
        if output_file:
            out_path = Path(output_file)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with open(out_path, "w") as f:
                json.dump(self.all_results, f, indent=2)
            print("[+] Results saved to: {}".format(out_path.absolute()))

        # Also save flat list
        flat = []
        for urls in self.all_results.values():
            flat.extend(urls)
        flat = sorted(set(flat))
        if flat:
            flat_file = out_path.with_suffix(".txt") if output_file else Path("dork_results.txt")
            with open(flat_file, "w") as f:
                for u in flat:
                    f.write(u + "\n")
            print("[+] Flat list saved to: {}".format(flat_file.absolute()))


def main():
    parser = argparse.ArgumentParser(
        description="Test Google/Bing dorks against a target domain and list discovered file URLs (no downloads).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s example.com
  %(prog)s target.com --engine bing --delay 3
  %(prog)s target.com --category documents configs --output results.json
  %(prog)s target.com --list-categories

Categories: documents, spreadsheets, presentations, databases, configs,
            backups, logs, archives, source_code, sensitive
        """
    )
    parser.add_argument("target", nargs="?", help="Target domain (e.g., example.com)")
    parser.add_argument("-e", "--engine", choices=["auto", "google", "bing"], default="auto",
                        help="Search engine (default: auto)")
    parser.add_argument("-c", "--category", action="append", dest="categories",
                        help="Dork category to run (can be used multiple times)")
    parser.add_argument("-d", "--delay", type=int, default=2,
                        help="Delay between requests in seconds (default: 2)")
    parser.add_argument("-m", "--max-results", type=int, default=30,
                        help="Max results per dork (default: 30)")
    parser.add_argument("-o", "--output", default="dork_results.json",
                        help="Output JSON file (default: dork_results.json)")
    parser.add_argument("--proxy", help="Proxy URL (e.g., http://127.0.0.1:8080)")
    parser.add_argument("--list-categories", action="store_true",
                        help="List available dork categories and exit")

    args = parser.parse_args()

    if args.list_categories:
        print("Available categories:")
        for cat, dorks in DORKS.items():
            print("  {} ({} dorks)".format(cat, len(dorks)))
        sys.exit(0)

    if not args.target:
        parser.print_help()
        sys.exit(1)

    scanner = DorkScanner(
        target_domain=args.target,
        delay=args.delay,
        proxy=args.proxy,
    )

    try:
        scanner.run(
            categories=args.categories,
            engine=args.engine,
            max_results=args.max_results,
            output_file=args.output,
        )
    except KeyboardInterrupt:
        print("")
        print("[!] Interrupted by user")
        sys.exit(1)


if __name__ == "__main__":
    main()
