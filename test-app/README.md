# XSS Testing Application

## ⚠️ WARNING

This is an **intentionally vulnerable** web application designed for security testing and education.

**DO NOT deploy to production or any public-facing environment!**

## Purpose

This application contains various XSS vulnerabilities for:
- Testing XSS detection tools
- Learning about XSS attack vectors
- Practicing secure coding
- Security training

## Installation

```bash
npm install
```

## Running the Application

```bash
npm start
```

The application will be available at: `http://localhost:3000`

## Vulnerable Endpoints

1. **Reflected XSS** - `/reflected?input=<payload>`
2. **Stored XSS** - `/stored` (comment system)
3. **DOM-based XSS** - `/dom#<payload>`
4. **Search XSS** - `/search?q=<payload>`
5. **JSONP Callback** - `/api/user?callback=<payload>`

## Testing Examples

### Reflected XSS
```
http://localhost:3000/reflected?input=<script>alert('XSS')</script>
```

### Stored XSS
1. Navigate to `/stored`
2. Submit: `<img src=x onerror=alert('XSS')>`
3. Comment is stored and executes for all viewers

### DOM-based XSS
```
http://localhost:3000/dom#<img src=x onerror=alert('DOM-XSS')>
```

### Search XSS
```
http://localhost:3000/search?q=<svg onload=alert('XSS')>
```

## Reset Test Data

```bash
curl -X POST http://localhost:3000/admin/reset
```

## Security Notice

This application is for **educational and testing purposes only**. It demonstrates common security vulnerabilities and should only be run in a controlled, isolated environment.

## Legal

By using this application, you agree to:
- Only use it for authorized testing
- Not deploy it to production
- Follow responsible disclosure practices
- Comply with all applicable laws
