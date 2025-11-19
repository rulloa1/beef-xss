#!/usr/bin/env python3
"""
XSS Vulnerability Scanner
For authorized security testing only
"""

import argparse
import requests
import urllib.parse
import concurrent.futures
import sys
import re
from colorama import Fore, Style, init
from bs4 import BeautifulSoup
from typing import List, Tuple, Dict
import warnings

# Suppress SSL warnings for testing environments
warnings.filterwarnings('ignore', message='Unverified HTTPS request')

# Initialize colorama
init(autoreset=True)

class XSSScanner:
    def __init__(self, url: str, wordlist: str = None, threads: int = 5, timeout: int = 10, verbose: bool = False):
        self.url = url
        self.wordlist = wordlist or 'payloads/xss_payloads.txt'
        self.threads = threads
        self.timeout = timeout
        self.verbose = verbose
        self.payloads = []
        self.vulnerabilities = []
        self.session = requests.Session()
        self.session.verify = False  # For testing only

    def load_payloads(self) -> None:
        """Load XSS payloads from wordlist file"""
        try:
            with open(self.wordlist, 'r', encoding='utf-8') as f:
                self.payloads = [
                    line.strip()
                    for line in f
                    if line.strip() and not line.strip().startswith('#')
                ]
            print(f"{Fore.GREEN}[+] Loaded {len(self.payloads)} payloads from {self.wordlist}")
        except FileNotFoundError:
            print(f"{Fore.RED}[!] Wordlist file not found: {self.wordlist}")
            sys.exit(1)

    def find_input_fields(self, url: str) -> List[Dict]:
        """Find all input fields and parameters in a page"""
        input_fields = []

        try:
            response = self.session.get(url, timeout=self.timeout)
            soup = BeautifulSoup(response.text, 'html.parser')

            # Find all forms
            forms = soup.find_all('form')
            for form in forms:
                action = form.get('action', '')
                method = form.get('method', 'get').lower()
                inputs = form.find_all('input')

                fields = {}
                for inp in inputs:
                    name = inp.get('name')
                    if name:
                        fields[name] = inp.get('value', 'test')

                if fields:
                    input_fields.append({
                        'action': action,
                        'method': method,
                        'fields': fields,
                        'type': 'form'
                    })

            # Parse URL parameters
            parsed = urllib.parse.urlparse(url)
            params = urllib.parse.parse_qs(parsed.query)
            if params:
                input_fields.append({
                    'action': url,
                    'method': 'get',
                    'fields': {k: v[0] for k, v in params.items()},
                    'type': 'url'
                })

        except Exception as e:
            if self.verbose:
                print(f"{Fore.YELLOW}[!] Error finding inputs: {e}")

        return input_fields

    def test_payload(self, url: str, param: str, payload: str, method: str = 'GET') -> Tuple[bool, str]:
        """Test a single payload against a parameter"""
        try:
            if method.upper() == 'GET':
                # Encode payload for URL
                params = {param: payload}
                response = self.session.get(url, params=params, timeout=self.timeout)
            else:
                # POST request
                data = {param: payload}
                response = self.session.post(url, data=data, timeout=self.timeout)

            # Check if payload is reflected in response
            if payload in response.text:
                # Check if it's in a dangerous context (not HTML encoded)
                soup = BeautifulSoup(response.text, 'html.parser')

                # Look for payload in script tags
                scripts = soup.find_all('script')
                for script in scripts:
                    if script.string and payload in script.string:
                        return True, "Script context"

                # Look for payload in HTML attributes
                if re.search(rf'<[^>]*{re.escape(payload)}[^>]*>', response.text):
                    return True, "HTML attribute context"

                # Look for payload in event handlers
                if re.search(rf'on\w+\s*=\s*["\']?[^"\']*{re.escape(payload)}', response.text, re.IGNORECASE):
                    return True, "Event handler context"

                # General reflection (might be encoded)
                return True, "Reflected (may be encoded)"

            return False, ""

        except Exception as e:
            if self.verbose:
                print(f"{Fore.YELLOW}[!] Error testing payload: {e}")
            return False, ""

    def scan_parameter(self, url: str, param: str, method: str = 'GET') -> None:
        """Scan a specific parameter with all payloads"""
        print(f"\n{Fore.CYAN}[*] Testing parameter: {param} (Method: {method})")

        found_vulns = []

        for payload in self.payloads:
            is_vuln, context = self.test_payload(url, param, payload, method)

            if is_vuln:
                vuln_info = {
                    'url': url,
                    'parameter': param,
                    'method': method,
                    'payload': payload,
                    'context': context
                }
                found_vulns.append(vuln_info)

                print(f"{Fore.RED}[!] VULNERABILITY FOUND!")
                print(f"    Parameter: {param}")
                print(f"    Payload: {payload[:100]}...")
                print(f"    Context: {context}")

                # Only test first few successful payloads to avoid spam
                if len(found_vulns) >= 3:
                    print(f"{Fore.YELLOW}[*] Multiple vulnerabilities found, moving to next parameter...")
                    break

        self.vulnerabilities.extend(found_vulns)

        if not found_vulns:
            print(f"{Fore.GREEN}[✓] No vulnerabilities found in parameter: {param}")

    def scan(self, param: str = None) -> None:
        """Main scanning function"""
        print(f"{Fore.CYAN}{'='*60}")
        print(f"{Fore.CYAN}XSS Vulnerability Scanner")
        print(f"{Fore.CYAN}Target: {self.url}")
        print(f"{Fore.CYAN}{'='*60}\n")

        self.load_payloads()

        if param:
            # Scan specific parameter
            print(f"{Fore.YELLOW}[*] Scanning specific parameter: {param}")
            self.scan_parameter(self.url, param)
        else:
            # Auto-discover and scan all parameters
            print(f"{Fore.YELLOW}[*] Auto-discovering input fields...")
            input_fields = self.find_input_fields(self.url)

            if not input_fields:
                print(f"{Fore.YELLOW}[!] No input fields found. Try specifying a parameter with --param")
                return

            print(f"{Fore.GREEN}[+] Found {len(input_fields)} input field(s)")

            for field_info in input_fields:
                action_url = field_info['action']
                if not action_url.startswith('http'):
                    # Resolve relative URLs
                    action_url = urllib.parse.urljoin(self.url, action_url)

                for param_name in field_info['fields']:
                    self.scan_parameter(action_url, param_name, field_info['method'])

        # Summary
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"{Fore.CYAN}Scan Complete")
        print(f"{Fore.CYAN}{'='*60}")
        print(f"{Fore.YELLOW}Total Vulnerabilities Found: {len(self.vulnerabilities)}")

        if self.vulnerabilities:
            print(f"\n{Fore.RED}[!] VULNERABLE PARAMETERS:")
            unique_params = set((v['parameter'], v['method']) for v in self.vulnerabilities)
            for param, method in unique_params:
                print(f"    - {param} ({method})")

    def generate_report(self, output_file: str = 'xss_report.txt') -> None:
        """Generate a detailed vulnerability report"""
        with open(output_file, 'w') as f:
            f.write("="*60 + "\n")
            f.write("XSS Vulnerability Scan Report\n")
            f.write("="*60 + "\n\n")
            f.write(f"Target URL: {self.url}\n")
            f.write(f"Total Vulnerabilities: {len(self.vulnerabilities)}\n\n")

            for i, vuln in enumerate(self.vulnerabilities, 1):
                f.write(f"Vulnerability #{i}\n")
                f.write(f"  URL: {vuln['url']}\n")
                f.write(f"  Parameter: {vuln['parameter']}\n")
                f.write(f"  Method: {vuln['method']}\n")
                f.write(f"  Context: {vuln['context']}\n")
                f.write(f"  Payload: {vuln['payload']}\n")
                f.write("\n")

        print(f"{Fore.GREEN}[+] Report saved to {output_file}")


def main():
    banner = f"""{Fore.RED}
    ╔═══════════════════════════════════════╗
    ║         XSS Scanner v1.0              ║
    ║    For Authorized Testing Only        ║
    ╚═══════════════════════════════════════╝
    {Style.RESET_ALL}"""

    print(banner)

    parser = argparse.ArgumentParser(
        description='XSS Vulnerability Scanner - For authorized testing only'
    )
    parser.add_argument('--url', '-u', required=True, help='Target URL to scan')
    parser.add_argument('--param', '-p', help='Specific parameter to test')
    parser.add_argument('--wordlist', '-w', help='Path to payload wordlist',
                        default='payloads/xss_payloads.txt')
    parser.add_argument('--threads', '-t', type=int, default=5,
                        help='Number of threads (default: 5)')
    parser.add_argument('--timeout', type=int, default=10,
                        help='Request timeout in seconds (default: 10)')
    parser.add_argument('--report', '-r', help='Generate report file')
    parser.add_argument('--verbose', '-v', action='store_true',
                        help='Verbose output')

    args = parser.parse_args()

    # Validate URL
    if not args.url.startswith(('http://', 'https://')):
        print(f"{Fore.RED}[!] Error: URL must start with http:// or https://")
        sys.exit(1)

    scanner = XSSScanner(
        url=args.url,
        wordlist=args.wordlist,
        threads=args.threads,
        timeout=args.timeout,
        verbose=args.verbose
    )

    try:
        scanner.scan(param=args.param)

        if args.report:
            scanner.generate_report(args.report)

    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}[!] Scan interrupted by user")
        sys.exit(0)


if __name__ == '__main__':
    main()
