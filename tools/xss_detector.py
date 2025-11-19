#!/usr/bin/env python3
"""
XSS Vulnerability Detector
Analyze source code for potential XSS vulnerabilities
For authorized security testing only
"""

import argparse
import re
import os
from pathlib import Path
from typing import List, Dict, Tuple
from colorama import Fore, Style, init

init(autoreset=True)

class XSSDetector:
    def __init__(self):
        # Dangerous sinks in JavaScript/Node.js
        self.js_sinks = [
            r'innerHTML\s*=',
            r'outerHTML\s*=',
            r'document\.write\(',
            r'document\.writeln\(',
            r'eval\(',
            r'setTimeout\(',
            r'setInterval\(',
            r'Function\(',
            r'\.html\(',  # jQuery
            r'\.append\(',  # jQuery
            r'dangerouslySetInnerHTML',  # React
        ]

        # Dangerous functions in PHP
        self.php_sinks = [
            r'echo\s+',
            r'print\s+',
            r'printf\s*\(',
            r'die\s*\(',
            r'exit\s*\(',
        ]

        # Dangerous functions in Python (Flask/Django)
        self.python_sinks = [
            r'render_template_string\(',
            r'Markup\(',
            r'\.safe\b',
            r'\|safe',  # Django template
        ]

        # User input sources
        self.input_sources = [
            r'request\.query',
            r'request\.body',
            r'request\.params',
            r'req\.query',
            r'req\.body',
            r'req\.params',
            r'\$_GET',
            r'\$_POST',
            r'\$_REQUEST',
            r'location\.hash',
            r'location\.search',
            r'window\.location',
            r'document\.URL',
            r'document\.referrer',
        ]

    def detect_js_xss(self, content: str, filepath: str) -> List[Dict]:
        """Detect potential XSS in JavaScript/TypeScript files"""
        vulnerabilities = []
        lines = content.split('\n')

        for line_num, line in enumerate(lines, 1):
            # Check for dangerous sinks
            for sink in self.js_sinks:
                if re.search(sink, line, re.IGNORECASE):
                    # Check if user input is involved
                    has_input = any(re.search(src, line, re.IGNORECASE) for src in self.input_sources)

                    # Check if sanitization is present
                    has_sanitization = any(keyword in line.lower() for keyword in
                                          ['escape', 'sanitize', 'encode', 'htmlspecialchars', 'textcontent'])

                    severity = 'HIGH' if has_input and not has_sanitization else 'MEDIUM'

                    vulnerabilities.append({
                        'file': filepath,
                        'line': line_num,
                        'code': line.strip(),
                        'sink': sink,
                        'severity': severity,
                        'description': f'Potential XSS via {sink}'
                    })

        return vulnerabilities

    def detect_php_xss(self, content: str, filepath: str) -> List[Dict]:
        """Detect potential XSS in PHP files"""
        vulnerabilities = []
        lines = content.split('\n')

        for line_num, line in enumerate(lines, 1):
            for sink in self.php_sinks:
                if re.search(sink, line, re.IGNORECASE):
                    has_input = any(re.search(src, line, re.IGNORECASE) for src in self.input_sources)
                    has_sanitization = any(keyword in line.lower() for keyword in
                                          ['htmlspecialchars', 'htmlentities', 'strip_tags', 'filter_var'])

                    severity = 'HIGH' if has_input and not has_sanitization else 'MEDIUM'

                    vulnerabilities.append({
                        'file': filepath,
                        'line': line_num,
                        'code': line.strip(),
                        'sink': sink,
                        'severity': severity,
                        'description': f'Potential XSS via {sink}'
                    })

        return vulnerabilities

    def detect_python_xss(self, content: str, filepath: str) -> List[Dict]:
        """Detect potential XSS in Python files"""
        vulnerabilities = []
        lines = content.split('\n')

        for line_num, line in enumerate(lines, 1):
            for sink in self.python_sinks:
                if re.search(sink, line, re.IGNORECASE):
                    has_input = any(re.search(src, line, re.IGNORECASE) for src in self.input_sources)
                    has_sanitization = any(keyword in line.lower() for keyword in
                                          ['escape', 'sanitize', 'bleach', 'markupsafe'])

                    severity = 'HIGH' if has_input and not has_sanitization else 'MEDIUM'

                    vulnerabilities.append({
                        'file': filepath,
                        'line': line_num,
                        'code': line.strip(),
                        'sink': sink,
                        'severity': severity,
                        'description': f'Potential XSS via {sink}'
                    })

        return vulnerabilities

    def detect_template_xss(self, content: str, filepath: str) -> List[Dict]:
        """Detect potential XSS in template files"""
        vulnerabilities = []
        lines = content.split('\n')

        # Patterns for unsafe template rendering
        unsafe_patterns = [
            (r'\{\{.*\|safe\}\}', 'Django safe filter'),
            (r'\{\{\{.*\}\}\}', 'Handlebars unescaped'),
            (r'<%=.*%>', 'EJS unescaped'),
            (r'\$\{.*\}', 'Template literal'),
        ]

        for line_num, line in enumerate(lines, 1):
            for pattern, desc in unsafe_patterns:
                if re.search(pattern, line):
                    vulnerabilities.append({
                        'file': filepath,
                        'line': line_num,
                        'code': line.strip(),
                        'sink': pattern,
                        'severity': 'MEDIUM',
                        'description': f'Potential XSS via {desc}'
                    })

        return vulnerabilities

    def scan_file(self, filepath: str) -> List[Dict]:
        """Scan a single file for XSS vulnerabilities"""
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()

            ext = Path(filepath).suffix.lower()

            if ext in ['.js', '.jsx', '.ts', '.tsx']:
                return self.detect_js_xss(content, filepath)
            elif ext == '.php':
                return self.detect_php_xss(content, filepath)
            elif ext == '.py':
                return self.detect_python_xss(content, filepath)
            elif ext in ['.html', '.ejs', '.hbs', '.handlebars', '.jinja', '.jinja2', '.twig']:
                return self.detect_template_xss(content, filepath)

        except Exception as e:
            print(f"{Fore.YELLOW}[!] Error scanning {filepath}: {e}")

        return []

    def scan_directory(self, directory: str) -> List[Dict]:
        """Recursively scan a directory for XSS vulnerabilities"""
        all_vulnerabilities = []

        # File extensions to scan
        extensions = {'.js', '.jsx', '.ts', '.tsx', '.php', '.py', '.html', '.ejs',
                     '.hbs', '.handlebars', '.jinja', '.jinja2', '.twig'}

        for root, dirs, files in os.walk(directory):
            # Skip common directories
            dirs[:] = [d for d in dirs if d not in ['node_modules', 'vendor', '.git', 'venv', '__pycache__']]

            for file in files:
                if Path(file).suffix.lower() in extensions:
                    filepath = os.path.join(root, file)
                    vulnerabilities = self.scan_file(filepath)
                    all_vulnerabilities.extend(vulnerabilities)

        return all_vulnerabilities


def main():
    parser = argparse.ArgumentParser(
        description='XSS Vulnerability Detector - For authorized testing only'
    )
    parser.add_argument('path', help='File or directory to scan')
    parser.add_argument('--severity', choices=['LOW', 'MEDIUM', 'HIGH', 'ALL'],
                       default='ALL', help='Minimum severity to report')
    parser.add_argument('--output', '-o', help='Output file for results')

    args = parser.parse_args()

    detector = XSSDetector()

    print(f"{Fore.CYAN}{'='*60}")
    print(f"{Fore.CYAN}XSS Vulnerability Detector")
    print(f"{Fore.CYAN}{'='*60}\n")

    # Scan path
    if os.path.isfile(args.path):
        vulnerabilities = detector.scan_file(args.path)
    elif os.path.isdir(args.path):
        print(f"{Fore.YELLOW}[*] Scanning directory: {args.path}")
        vulnerabilities = detector.scan_directory(args.path)
    else:
        print(f"{Fore.RED}[!] Invalid path: {args.path}")
        return

    # Filter by severity
    if args.severity != 'ALL':
        severity_order = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2}
        min_severity = severity_order[args.severity]
        vulnerabilities = [v for v in vulnerabilities if severity_order[v['severity']] >= min_severity]

    # Display results
    print(f"\n{Fore.GREEN}[+] Scan complete. Found {len(vulnerabilities)} potential issue(s)\n")

    if vulnerabilities:
        for vuln in vulnerabilities:
            color = Fore.RED if vuln['severity'] == 'HIGH' else Fore.YELLOW
            print(f"{color}[{vuln['severity']}] {vuln['file']}:{vuln['line']}")
            print(f"  Description: {vuln['description']}")
            print(f"  Code: {vuln['code']}")
            print()

    # Save to file if requested
    if args.output:
        with open(args.output, 'w') as f:
            f.write("XSS Vulnerability Scan Results\n")
            f.write("="*60 + "\n\n")
            for vuln in vulnerabilities:
                f.write(f"[{vuln['severity']}] {vuln['file']}:{vuln['line']}\n")
                f.write(f"Description: {vuln['description']}\n")
                f.write(f"Code: {vuln['code']}\n\n")
        print(f"{Fore.GREEN}[+] Results saved to {args.output}")


if __name__ == '__main__':
    main()
