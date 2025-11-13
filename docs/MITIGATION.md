# XSS Vulnerability Mitigation Guide

## Quick Reference

| Context | Encoding Function | Example |
|---------|------------------|---------|
| HTML Body | HTML Entity Encode | `&lt;script&gt;` → `&amp;lt;script&amp;gt;` |
| HTML Attribute | HTML Attribute Encode | Use quotes, encode `&<>"'` |
| JavaScript | JavaScript Encode | Escape special chars with `\xHH` |
| URL Parameter | URL Encode | `<script>` → `%3Cscript%3E` |
| CSS | CSS Encode | Escape with `\` |

## Language-Specific Mitigation

### Python (Flask/Django)

#### Flask

```python
from flask import Flask, render_template_string, escape
from markupsafe import Markup

app = Flask(__name__)

# ✅ SAFE: Automatic escaping with Jinja2
@app.route('/user/<username>')
def show_user(username):
    return render_template('user.html', username=username)

# Template: user.html
# {{ username }}  <!-- Automatically escaped -->

# ✅ SAFE: Manual escaping
@app.route('/search')
def search():
    query = request.args.get('q', '')
    safe_query = escape(query)
    return f"<h1>Results for: {safe_query}</h1>"

# ❌ DANGEROUS: Marking as safe
@app.route('/unsafe')
def unsafe():
    html = request.args.get('html', '')
    # DON'T DO THIS with user input
    return render_template_string(Markup(html))
```

#### Django

```python
from django.utils.html import escape, format_html
from django.shortcuts import render

# ✅ SAFE: Template auto-escaping (default)
def user_profile(request, username):
    return render(request, 'profile.html', {
        'username': username  # Automatically escaped
    })

# Template: profile.html
# {{ username }}  <!-- Auto-escaped -->
# {{ username|safe }}  <!-- DON'T use |safe with user input -->

# ✅ SAFE: Manual escaping
def search_results(request):
    query = request.GET.get('q', '')
    safe_query = escape(query)
    return HttpResponse(f"<h1>Results for: {safe_query}</h1>")

# ✅ SAFE: format_html for mixing safe and unsafe content
def display_message(request):
    user_name = request.GET.get('name', '')
    return HttpResponse(
        format_html('<h1>Hello, {}</h1>', user_name)
    )
```

### JavaScript/Node.js

#### Express.js

```javascript
const express = require('express');
const validator = require('validator');
const escape = require('escape-html');

const app = express();

// ✅ SAFE: Use template engines with auto-escaping
app.set('view engine', 'ejs');  // EJS escapes by default with <%= %>

app.get('/user/:name', (req, res) => {
    res.render('user', { name: req.params.name });
});
// Template: <%= name %>  <!-- Auto-escaped -->

// ✅ SAFE: Manual escaping
app.get('/search', (req, res) => {
    const query = escape(req.query.q || '');
    res.send(`<h1>Search: ${query}</h1>`);
});

// ✅ SAFE: Input validation
app.post('/username', (req, res) => {
    const username = req.body.username;

    if (!validator.isAlphanumeric(username)) {
        return res.status(400).send('Invalid username');
    }

    // Safe to use after validation
    res.send(`Welcome, ${username}`);
});

// ❌ DANGEROUS: Never do this
app.get('/unsafe', (req, res) => {
    const html = req.query.html;
    res.send(html);  // VULNERABLE!
});
```

#### React

```jsx
import DOMPurify from 'dompurify';

function UserProfile({ userData }) {
    // ✅ SAFE: React escapes by default
    return (
        <div>
            <h1>{userData.name}</h1>
            <p>{userData.bio}</p>
        </div>
    );

    // ❌ DANGEROUS: dangerouslySetInnerHTML
    // DON'T do this with user input
    return (
        <div dangerouslySetInnerHTML={{__html: userData.html}} />
    );

    // ✅ SAFER: If you must use HTML, sanitize it
    const sanitizedHtml = DOMPurify.sanitize(userData.html);
    return (
        <div dangerouslySetInnerHTML={{__html: sanitizedHtml}} />
    );
}
```

#### Client-Side JavaScript

```javascript
// ✅ SAFE: Using textContent
function displayMessage(message) {
    document.getElementById('output').textContent = message;
}

// ✅ SAFE: Creating elements
function addComment(comment) {
    const div = document.createElement('div');
    div.textContent = comment;  // Safe
    document.getElementById('comments').appendChild(div);
}

// ❌ DANGEROUS: innerHTML with user input
function unsafeDisplay(userInput) {
    document.getElementById('output').innerHTML = userInput;  // VULNERABLE!
}

// ✅ SAFE: Sanitize if HTML is needed
function safeHtmlDisplay(userHtml) {
    // Use DOMPurify library
    const clean = DOMPurify.sanitize(userHtml);
    document.getElementById('output').innerHTML = clean;
}

// ✅ SAFE: Avoid eval and similar functions
// ❌ eval(userInput)
// ❌ setTimeout(userInput, 1000)
// ❌ setInterval(userInput, 1000)
// ❌ Function(userInput)()

// ✅ Use safe alternatives
setTimeout(() => {
    // Your code here
}, 1000);
```

### PHP

```php
<?php
// ✅ SAFE: htmlspecialchars (most common)
$username = $_GET['username'];
echo "<h1>Welcome, " . htmlspecialchars($username, ENT_QUOTES, 'UTF-8') . "</h1>";

// ✅ SAFE: htmlentities
echo "<div>" . htmlentities($userInput, ENT_QUOTES, 'UTF-8') . "</div>";

// ✅ SAFE: For JavaScript context
function jsEscape($str) {
    return json_encode($str, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
}

echo "<script>var username = " . jsEscape($username) . ";</script>";

// ✅ SAFE: URL encoding
$searchQuery = $_GET['q'];
$encodedQuery = urlencode($searchQuery);
echo "<a href=\"search.php?q=$encodedQuery\">Search</a>";

// ✅ SAFE: Using a templating engine (Twig)
// In PHP
$twig->render('template.html', ['username' => $username]);

// In template.html
// {{ username }}  <!-- Auto-escaped -->

// ❌ DANGEROUS: Direct output
echo "<div>" . $_GET['input'] . "</div>";  // VULNERABLE!
?>
```

### Java (Spring)

```java
import org.springframework.web.util.HtmlUtils;
import org.owasp.encoder.Encode;

@Controller
public class UserController {

    // ✅ SAFE: Thymeleaf auto-escapes by default
    @GetMapping("/user/{username}")
    public String showUser(@PathVariable String username, Model model) {
        model.addAttribute("username", username);
        return "user";  // Thymeleaf template
    }
    // Template: <div th:text="${username}"></div>  <!-- Auto-escaped -->

    // ✅ SAFE: Manual escaping with Spring
    @GetMapping("/search")
    public String search(@RequestParam String query) {
        String safeQuery = HtmlUtils.htmlEscape(query);
        return "<h1>Results for: " + safeQuery + "</h1>";
    }

    // ✅ SAFE: Using OWASP Java Encoder
    @GetMapping("/message")
    public String message(@RequestParam String msg) {
        String safeMsg = Encode.forHtml(msg);
        return "<div>" + safeMsg + "</div>";
    }

    // ✅ SAFE: For JavaScript context
    @GetMapping("/script")
    public String script(@RequestParam String data) {
        String safeData = Encode.forJavaScript(data);
        return "<script>var data = '" + safeData + "';</script>";
    }
}
```

## Content Security Policy (CSP)

### Basic CSP Implementation

#### Express.js
```javascript
const helmet = require('helmet');

app.use(helmet.contentSecurityPolicy({
    directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'nonce-{RANDOM}'"],
        styleSrc: ["'self'", "'nonce-{RANDOM}'"],
        imgSrc: ["'self'", "data:", "https:"],
        connectSrc: ["'self'"],
        fontSrc: ["'self'"],
        objectSrc: ["'none'"],
        mediaSrc: ["'self'"],
        frameSrc: ["'none'"],
    }
}));
```

#### Nginx
```nginx
add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'nonce-random123'; style-src 'self' 'nonce-random456'; object-src 'none';" always;
```

#### Apache
```apache
Header set Content-Security-Policy "default-src 'self'; script-src 'self' 'nonce-random123'; object-src 'none';"
```

### Using Nonces

```javascript
// Generate random nonce for each request
const crypto = require('crypto');

app.use((req, res, next) => {
    res.locals.nonce = crypto.randomBytes(16).toString('base64');
    next();
});

// Set CSP with nonce
app.use((req, res, next) => {
    res.setHeader(
        'Content-Security-Policy',
        `script-src 'self' 'nonce-${res.locals.nonce}'`
    );
    next();
});

// Use in template
// <script nonce="<%= nonce %>">alert('Safe!');</script>
```

## Additional Security Headers

```javascript
// Express.js with Helmet
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'"]
        }
    },
    xssFilter: true,  // X-XSS-Protection
    noSniff: true,    // X-Content-Type-Options
    frameguard: {     // X-Frame-Options
        action: 'deny'
    }
}));
```

## Cookie Security

```javascript
// Secure cookie configuration
res.cookie('sessionId', sessionId, {
    httpOnly: true,      // Prevents JavaScript access
    secure: true,        // HTTPS only
    sameSite: 'strict',  // CSRF protection
    maxAge: 3600000,     // 1 hour
    signed: true         // Cookie signature verification
});
```

## Input Validation Libraries

### JavaScript
```bash
npm install validator express-validator
```

```javascript
const { body, validationResult } = require('express-validator');

app.post('/user',
    body('email').isEmail(),
    body('username').isAlphanumeric().isLength({ min: 3, max: 20 }),
    (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({ errors: errors.array() });
        }
        // Process valid input
    }
);
```

### Python
```bash
pip install validators bleach
```

```python
import validators
import bleach

# Validate
if not validators.email(email):
    raise ValueError("Invalid email")

# Sanitize HTML
clean_html = bleach.clean(
    user_html,
    tags=['p', 'br', 'strong', 'em'],
    attributes={},
    strip=True
)
```

## Testing Your Defenses

### Quick Test Payloads

```javascript
// Test these in your application
const testPayloads = [
    '<script>alert(1)</script>',
    '<img src=x onerror=alert(1)>',
    '"><script>alert(1)</script>',
    "';alert(1)//",
    'javascript:alert(1)',
    '<svg onload=alert(1)>'
];

// None should execute
```

### Automated Testing

```bash
# Using the included scanner
python xss_scanner.py --url http://localhost:3000 --wordlist payloads/xss_payloads.txt

# Using code detector
python tools/xss_detector.py /path/to/your/code
```

## Checklist

- [ ] All user input is validated
- [ ] Output is properly encoded for context
- [ ] CSP headers are implemented
- [ ] Cookies have httpOnly and secure flags
- [ ] Template engines use auto-escaping
- [ ] No use of dangerous functions (eval, innerHTML)
- [ ] Security headers are configured
- [ ] Regular security testing is performed
- [ ] Dependencies are kept up to date
- [ ] Security training for development team

## Common Mistakes to Avoid

1. **Client-side validation only** - Always validate on server
2. **Blacklisting** - Use allowlists instead
3. **Encoding too late** - Encode at output, not storage
4. **Wrong encoding** - Match encoding to context
5. **Trusting sanitization** - Defense in depth
6. **Forgetting about DOM** - Client-side vulnerabilities
7. **Incomplete CSP** - Cover all resource types
8. **Not testing** - Regular security assessments

## References

- [OWASP XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [CSP Reference](https://content-security-policy.com/)
- [DOMPurify](https://github.com/cure53/DOMPurify)
- [OWASP Java Encoder](https://owasp.org/www-project-java-encoder/)
