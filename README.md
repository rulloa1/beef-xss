# BeEF-XSS Security Testing Toolkit

A comprehensive toolkit for testing Cross-Site Scripting (XSS) vulnerabilities in web applications. This project is designed for authorized security testing, penetration testing, and educational purposes.

## ⚠️ LEGAL DISCLAIMER

**AUTHORIZED USE ONLY**

This toolkit is provided for educational purposes and authorized security testing only. You must:

- ✅ Only use on systems you own or have explicit written permission to test
- ✅ Obtain proper authorization before conducting any security assessments
- ✅ Follow responsible disclosure practices for any vulnerabilities found
- ✅ Comply with all applicable laws and regulations

**Unauthorized access to computer systems is illegal.** Misuse of these tools may result in criminal prosecution.

## 🎯 Features

- **XSS Payload Library**: Comprehensive collection of XSS test payloads
- **Automated Scanner**: Python-based XSS vulnerability scanner
- **Vulnerable Test App**: Practice application for learning XSS detection
- **Detection Tools**: Scripts to identify and classify XSS vulnerabilities
- **Prevention Guide**: Best practices for XSS mitigation

## 📋 Requirements

- Python 3.7+
- Node.js 14+ (for test application)
- Required Python packages (see requirements.txt)

## 🚀 Quick Start

1. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   cd test-app && npm install
   ```

2. **Run the vulnerable test application**:
   ```bash
   cd test-app
   npm start
   ```

3. **Run the XSS scanner**:
   ```bash
   python xss_scanner.py --url http://localhost:3000 --wordlist payloads/xss_payloads.txt
   ```

## 📁 Project Structure

```
beef-xss/
├── xss_scanner.py          # Main XSS vulnerability scanner
├── payloads/               # XSS payload collections
│   ├── xss_payloads.txt   # Standard payloads
│   ├── advanced_payloads.txt
│   └── bypass_payloads.txt
├── test-app/              # Vulnerable web application for testing
│   ├── server.js
│   ├── public/
│   └── package.json
├── tools/                 # Additional security tools
│   ├── payload_generator.py
│   ├── xss_detector.py
│   └── report_generator.py
├── docs/                  # Documentation
│   ├── XSS_GUIDE.md
│   ├── MITIGATION.md
│   └── EXAMPLES.md
└── requirements.txt
```

## 🔧 Usage Examples

### Basic Scan
```bash
python xss_scanner.py --url https://target.example.com --param search
```

### Advanced Scan with Custom Payloads
```bash
python xss_scanner.py --url https://target.example.com --wordlist custom_payloads.txt --threads 5
```

### Generate Custom Payloads
```bash
python tools/payload_generator.py --template alert --encode url
```

## 🛡️ XSS Types Covered

- **Reflected XSS**: Immediate script execution from request
- **Stored XSS**: Persistent malicious scripts in database
- **DOM-based XSS**: Client-side JavaScript vulnerabilities
- **Blind XSS**: Delayed execution in admin panels

## 📚 Learning Resources

- [OWASP XSS Guide](https://owasp.org/www-community/attacks/xss/)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security/cross-site-scripting)
- See `docs/XSS_GUIDE.md` for detailed explanations

## 🤝 Contributing

Contributions are welcome! Please ensure all submissions:
- Include proper documentation
- Follow responsible disclosure practices
- Add tests for new features
- Update documentation as needed

## 📝 License

MIT License - See LICENSE file for details

## ⚖️ Responsible Disclosure

If you discover vulnerabilities using this toolkit:
1. Do not exploit beyond proof-of-concept
2. Document findings professionally
3. Contact the organization privately
4. Allow reasonable time for patching
5. Follow coordinated disclosure timelines

## 📧 Contact

For questions about authorized security testing or responsible disclosure, please consult with qualified security professionals and legal counsel.

---

**Remember: With great power comes great responsibility. Test ethically, test legally, test safely.**
