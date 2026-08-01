#!/usr/bin/env python3
"""
SubProbe - Fast HTTP/HTTPS subdomain prober (httpx-like)
Usage:
    python subprobe.py -l subdomains.txt
    cat subs.txt | python subprobe.py
    python subprobe.py -l subs.txt -t 50 -o alive.txt
"""

import sys
import argparse
import concurrent.futures
import urllib3
from urllib.parse import urljoin
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Colors
R = "\033[91m"
G = "\033[92m"
Y = "\033[93m"
B = "\033[94m"
C = "\033[96m"
W = "\033[0m"

def build_session(timeout, retries=1):
    session = requests.Session()
    adapter = HTTPAdapter(
        max_retries=Retry(
            total=retries,
            backoff_factor=0.1,
            status_forcelist=[500, 502, 503, 504]
        ),
        pool_connections=100,
        pool_maxsize=100
    )
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.verify = False
    session.timeout = timeout
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    })
    return session

def extract_title(html):
    try:
        start = html.lower().find("<title>")
        end = html.lower().find("</title>")
        if start != -1 and end != -1:
            return html[start+7:end].strip()[:80]
    except Exception:
        pass
    return ""

def probe_target(session, target, args):
    schemes = ["https", "http"] if not args.no_https else ["http"]
    ports = []
    if args.ports:
        ports = [int(p.strip()) for p in args.ports.split(",")]
    else:
        ports = [None]

    results = []
    for scheme in schemes:
        for port in ports:
            if port:
                url = f"{scheme}://{target}:{port}"
            else:
                url = f"{scheme}://{target}"

            try:
                resp = session.get(
                    url,
                    timeout=args.timeout,
                    allow_redirects=args.follow_redirects,
                    stream=True
                )
                resp.close()

                status = resp.status_code
                server = resp.headers.get("Server", "")
                clen = resp.headers.get("Content-Length", "")
                title = extract_title(resp.text) if args.title else ""
                location = resp.headers.get("Location", "") if status in (301, 302, 307, 308) else ""

                # Filter by status code
                if args.match_code and status not in args.match_code:
                    continue
                if args.exclude_code and status in args.exclude_code:
                    continue

                color = G if status < 300 else (Y if status < 400 else (C if status < 500 else R))
                result_line = f"{color}{url:<50}{W} [{color}{status}{W}]"
                if server:
                    result_line += f" [{B}{server[:20]}{W}]"
                if clen:
                    result_line += f" [{clen}]"
                if title:
                    result_line += f" [{Y}{title}{W}]"
                if location and args.follow_redirects is False:
                    result_line += f" -> {location[:60]}"

                results.append((url, result_line))
                if args.first_success:
                    break
            except requests.exceptions.Timeout:
                if args.verbose:
                    print(f"{R}[TIMEOUT]{W} {url}")
            except requests.exceptions.ConnectionError:
                if args.verbose:
                    print(f"{R}[CONNERR]{W} {url}")
            except Exception as e:
                if args.verbose:
                    print(f"{R}[ERROR]{W} {url} - {e}")
        if results and args.first_success:
            break
    return results

def main():
    parser = argparse.ArgumentParser(description="SubProbe - Fast HTTP/HTTPS prober")
    parser.add_argument("-l", "--list", help="File containing subdomains")
    parser.add_argument("-o", "--output", help="Output file for alive URLs")
    parser.add_argument("-t", "--threads", type=int, default=30, help="Concurrent threads (default: 30)")
    parser.add_argument("--timeout", type=int, default=8, help="Request timeout in seconds (default: 8)")
    parser.add_argument("--ports", help="Additional ports to probe, e.g. 8080,8443")
    parser.add_argument("--no-https", action="store_true", help="Probe HTTP only")
    parser.add_argument("--title", action="store_true", help="Extract page title")
    parser.add_argument("--follow-redirects", action="store_true", help="Follow redirects")
    parser.add_argument("--first-success", action="store_true", help="Stop after first successful scheme/port")
    parser.add_argument("-mc", "--match-code", type=lambda s: [int(x) for x in s.split(",")], help="Match status codes, e.g. 200,301")
    parser.add_argument("-fc", "--exclude-code", type=lambda s: [int(x) for x in s.split(",")], help="Filter status codes, e.g. 404")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose errors")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    args = parser.parse_args()

    global R, G, Y, B, C, W
    if args.no_color:
        R = G = Y = B = C = W = ""

    # Read targets
    targets = []
    if args.list:
        with open(args.list, "r") as f:
            targets = [line.strip() for line in f if line.strip()]
    elif not sys.stdin.isatty():
        targets = [line.strip() for line in sys.stdin if line.strip()]
    else:
        parser.print_help()
        sys.exit(1)

    if not targets:
        print("[!] No targets provided.")
        sys.exit(1)

    print(f"[*] Probing {len(targets)} target(s) with {args.threads} threads...\n")

    session = build_session(args.timeout)
    alive = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as executor:
        future_to_target = {
            executor.submit(probe_target, session, t, args): t for t in targets
        }
        for future in concurrent.futures.as_completed(future_to_target):
            results = future.result()
            for url, line in results:
                print(line)
                alive.append(url)

    print(f"\n[*] Done. {len(alive)} alive host(s) found.")
    if args.output and alive:
        with open(args.output, "w") as f:
            f.write("\n".join(alive) + "\n")
        print(f"[*] Saved to {args.output}")

if __name__ == "__main__":
    main()
