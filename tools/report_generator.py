#!/usr/bin/env python3
"""
XSS Vulnerability Report Generator
Generate professional security assessment reports
For authorized security testing only
"""

import argparse
import json
from datetime import datetime
from typing import List, Dict


class ReportGenerator:
    def __init__(self, findings: List[Dict], target: str):
        self.findings = findings
        self.target = target
        self.timestamp = datetime.now()

    def generate_text_report(self, output_file: str) -> None:
        """Generate a text-based security report"""
        with open(output_file, 'w') as f:
            # Header
            f.write("="*70 + "\n")
            f.write("         CROSS-SITE SCRIPTING (XSS) VULNERABILITY ASSESSMENT\n")
            f.write("="*70 + "\n\n")

            # Metadata
            f.write(f"Target Application: {self.target}\n")
            f.write(f"Assessment Date: {self.timestamp.strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Total Findings: {len(self.findings)}\n")
            f.write("\n" + "="*70 + "\n\n")

            # Executive Summary
            f.write("EXECUTIVE SUMMARY\n")
            f.write("-" * 70 + "\n\n")

            severity_counts = {
                'HIGH': len([f for f in self.findings if f.get('severity') == 'HIGH']),
                'MEDIUM': len([f for f in self.findings if f.get('severity') == 'MEDIUM']),
                'LOW': len([f for f in self.findings if f.get('severity') == 'LOW']),
            }

            f.write(f"This assessment identified {len(self.findings)} potential XSS vulnerabilities:\n\n")
            f.write(f"  • HIGH Severity:   {severity_counts['HIGH']}\n")
            f.write(f"  • MEDIUM Severity: {severity_counts['MEDIUM']}\n")
            f.write(f"  • LOW Severity:    {severity_counts['LOW']}\n\n")

            # Risk Assessment
            if severity_counts['HIGH'] > 0:
                risk_level = "CRITICAL"
            elif severity_counts['MEDIUM'] > 0:
                risk_level = "HIGH"
            else:
                risk_level = "MEDIUM"

            f.write(f"Overall Risk Level: {risk_level}\n\n")
            f.write("="*70 + "\n\n")

            # Detailed Findings
            f.write("DETAILED FINDINGS\n")
            f.write("-" * 70 + "\n\n")

            for i, finding in enumerate(self.findings, 1):
                f.write(f"Finding #{i}\n")
                f.write(f"{'='*70}\n\n")
                f.write(f"Severity: {finding.get('severity', 'UNKNOWN')}\n")
                f.write(f"Type: {finding.get('type', 'XSS Vulnerability')}\n\n")

                if 'url' in finding:
                    f.write(f"Affected URL: {finding['url']}\n")
                if 'parameter' in finding:
                    f.write(f"Vulnerable Parameter: {finding['parameter']}\n")
                if 'method' in finding:
                    f.write(f"HTTP Method: {finding['method']}\n")

                f.write("\nDescription:\n")
                f.write(f"{finding.get('description', 'Cross-Site Scripting vulnerability detected')}\n\n")

                if 'payload' in finding:
                    f.write("Proof of Concept:\n")
                    f.write(f"{finding['payload']}\n\n")

                if 'context' in finding:
                    f.write(f"Context: {finding['context']}\n\n")

                f.write("Remediation:\n")
                f.write(self.get_remediation_advice(finding))
                f.write("\n\n")

            # General Recommendations
            f.write("="*70 + "\n\n")
            f.write("GENERAL RECOMMENDATIONS\n")
            f.write("-" * 70 + "\n\n")
            f.write(self.get_general_recommendations())

            # Footer
            f.write("\n" + "="*70 + "\n")
            f.write("END OF REPORT\n")
            f.write("="*70 + "\n")

        print(f"[+] Text report generated: {output_file}")

    def generate_json_report(self, output_file: str) -> None:
        """Generate a JSON-based security report"""
        report = {
            'metadata': {
                'target': self.target,
                'timestamp': self.timestamp.isoformat(),
                'total_findings': len(self.findings),
                'severity_breakdown': {
                    'high': len([f for f in self.findings if f.get('severity') == 'HIGH']),
                    'medium': len([f for f in self.findings if f.get('severity') == 'MEDIUM']),
                    'low': len([f for f in self.findings if f.get('severity') == 'LOW']),
                }
            },
            'findings': self.findings,
            'recommendations': self.get_general_recommendations()
        }

        with open(output_file, 'w') as f:
            json.dump(report, f, indent=2)

        print(f"[+] JSON report generated: {output_file}")

    def generate_html_report(self, output_file: str) -> None:
        """Generate an HTML-based security report"""
        severity_counts = {
            'HIGH': len([f for f in self.findings if f.get('severity') == 'HIGH']),
            'MEDIUM': len([f for f in self.findings if f.get('severity') == 'MEDIUM']),
            'LOW': len([f for f in self.findings if f.get('severity') == 'LOW']),
        }

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>XSS Vulnerability Assessment Report</title>
    <style>
        body {{
            font-family: Arial, sans-serif;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background-color: #f5f5f5;
        }}
        .header {{
            background-color: #2c3e50;
            color: white;
            padding: 30px;
            text-align: center;
            border-radius: 5px;
        }}
        .metadata {{
            background-color: white;
            padding: 20px;
            margin: 20px 0;
            border-radius: 5px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .summary {{
            display: flex;
            justify-content: space-around;
            margin: 20px 0;
        }}
        .severity-box {{
            background-color: white;
            padding: 20px;
            border-radius: 5px;
            text-align: center;
            flex: 1;
            margin: 0 10px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .high {{ border-left: 5px solid #e74c3c; }}
        .medium {{ border-left: 5px solid #f39c12; }}
        .low {{ border-left: 5px solid #3498db; }}
        .finding {{
            background-color: white;
            padding: 20px;
            margin: 20px 0;
            border-radius: 5px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .finding h3 {{
            margin-top: 0;
            color: #2c3e50;
        }}
        .severity-badge {{
            display: inline-block;
            padding: 5px 10px;
            border-radius: 3px;
            color: white;
            font-weight: bold;
        }}
        .severity-high {{ background-color: #e74c3c; }}
        .severity-medium {{ background-color: #f39c12; }}
        .severity-low {{ background-color: #3498db; }}
        code {{
            background-color: #ecf0f1;
            padding: 2px 5px;
            border-radius: 3px;
            font-family: 'Courier New', monospace;
        }}
        pre {{
            background-color: #2c3e50;
            color: #ecf0f1;
            padding: 15px;
            border-radius: 5px;
            overflow-x: auto;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>XSS Vulnerability Assessment Report</h1>
        <p>Confidential - For Authorized Recipients Only</p>
    </div>

    <div class="metadata">
        <h2>Assessment Metadata</h2>
        <p><strong>Target:</strong> {self.target}</p>
        <p><strong>Date:</strong> {self.timestamp.strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p><strong>Total Findings:</strong> {len(self.findings)}</p>
    </div>

    <h2>Executive Summary</h2>
    <div class="summary">
        <div class="severity-box high">
            <h3>{severity_counts['HIGH']}</h3>
            <p>High Severity</p>
        </div>
        <div class="severity-box medium">
            <h3>{severity_counts['MEDIUM']}</h3>
            <p>Medium Severity</p>
        </div>
        <div class="severity-box low">
            <h3>{severity_counts['LOW']}</h3>
            <p>Low Severity</p>
        </div>
    </div>

    <h2>Detailed Findings</h2>
"""

        for i, finding in enumerate(self.findings, 1):
            severity = finding.get('severity', 'UNKNOWN').lower()
            html += f"""
    <div class="finding">
        <h3>Finding #{i}: <span class="severity-badge severity-{severity}">{finding.get('severity', 'UNKNOWN')}</span></h3>
        <p><strong>Description:</strong> {finding.get('description', 'XSS Vulnerability')}</p>
"""
            if 'url' in finding:
                html += f"        <p><strong>URL:</strong> <code>{finding['url']}</code></p>\n"
            if 'parameter' in finding:
                html += f"        <p><strong>Parameter:</strong> <code>{finding['parameter']}</code></p>\n"
            if 'payload' in finding:
                html += f"        <p><strong>Proof of Concept:</strong></p>\n"
                html += f"        <pre>{finding['payload']}</pre>\n"

            html += "    </div>\n"

        html += """
    <div class="metadata">
        <h2>Recommendations</h2>
        <pre style="background-color: white; color: #2c3e50;">""" + self.get_general_recommendations() + """</pre>
    </div>
</body>
</html>"""

        with open(output_file, 'w') as f:
            f.write(html)

        print(f"[+] HTML report generated: {output_file}")

    def get_remediation_advice(self, finding: Dict) -> str:
        """Get specific remediation advice for a finding"""
        advice = """
1. Input Validation:
   - Implement strict input validation
   - Use allowlists for acceptable input patterns
   - Reject or sanitize potentially malicious input

2. Output Encoding:
   - HTML encode all user-controlled data before rendering
   - Use context-appropriate encoding (HTML, JavaScript, URL, CSS)
   - Never trust user input, even if previously validated

3. Content Security Policy:
   - Implement CSP headers to restrict script execution
   - Use nonce or hash-based CSP for inline scripts
   - Disallow unsafe-inline and unsafe-eval

4. Framework-Specific Protections:
   - Use auto-escaping templates (React, Angular, Vue)
   - Avoid dangerouslySetInnerHTML or similar functions
   - Use textContent instead of innerHTML when possible
"""
        return advice

    def get_general_recommendations(self) -> str:
        """Get general security recommendations"""
        return """
GENERAL SECURITY RECOMMENDATIONS

1. Input Validation and Sanitization
   • Validate all user input on the server-side
   • Use allowlists rather than denylists
   • Implement strict type checking

2. Output Encoding
   • HTML-encode output in HTML contexts
   • JavaScript-encode output in JavaScript contexts
   • URL-encode output in URL parameters
   • CSS-encode output in CSS contexts

3. Content Security Policy (CSP)
   • Implement strict CSP headers
   • Avoid 'unsafe-inline' and 'unsafe-eval'
   • Use nonces or hashes for legitimate inline scripts

4. HTTPOnly and Secure Cookies
   • Set HttpOnly flag on session cookies
   • Use Secure flag for HTTPS-only cookies
   • Implement SameSite attribute

5. Framework Security Features
   • Keep frameworks and libraries up to date
   • Use auto-escaping template engines
   • Enable built-in XSS protections

6. Security Testing
   • Conduct regular penetration testing
   • Implement automated security scanning in CI/CD
   • Perform code reviews with security focus

7. Security Headers
   • X-XSS-Protection: 1; mode=block
   • X-Content-Type-Options: nosniff
   • X-Frame-Options: DENY or SAMEORIGIN

8. Developer Training
   • Train developers on secure coding practices
   • Conduct security awareness programs
   • Share lessons learned from vulnerabilities
"""


def main():
    parser = argparse.ArgumentParser(
        description='XSS Report Generator - For authorized testing only'
    )
    parser.add_argument('--input', '-i', required=True,
                       help='Input JSON file with findings')
    parser.add_argument('--target', '-t', required=True,
                       help='Target application name/URL')
    parser.add_argument('--format', '-f', choices=['text', 'json', 'html', 'all'],
                       default='text', help='Report format')
    parser.add_argument('--output', '-o', default='xss_report',
                       help='Output file prefix (without extension)')

    args = parser.parse_args()

    # Load findings
    try:
        with open(args.input, 'r') as f:
            findings = json.load(f)
    except Exception as e:
        print(f"[!] Error loading findings: {e}")
        return

    generator = ReportGenerator(findings, args.target)

    # Generate reports
    if args.format == 'text' or args.format == 'all':
        generator.generate_text_report(f"{args.output}.txt")

    if args.format == 'json' or args.format == 'all':
        generator.generate_json_report(f"{args.output}.json")

    if args.format == 'html' or args.format == 'all':
        generator.generate_html_report(f"{args.output}.html")

    print("\n[+] Report generation complete!")


if __name__ == '__main__':
    main()
