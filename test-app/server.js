/**
 * Intentionally Vulnerable XSS Test Application
 * WARNING: This application contains security vulnerabilities by design
 * ONLY use for authorized security testing and education
 * DO NOT deploy to production environments
 */

const express = require('express');
const path = require('path');
const bodyParser = require('body-parser');

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(express.static('public'));

// In-memory storage for testing
let comments = [];
let searchHistory = [];

// Home page
app.get('/', (req, res) => {
    res.send(`
<!DOCTYPE html>
<html>
<head>
    <title>XSS Testing Lab</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 800px; margin: 50px auto; padding: 20px; }
        .warning { background: #ff6b6b; color: white; padding: 15px; border-radius: 5px; margin-bottom: 20px; }
        .container { background: #f8f9fa; padding: 20px; border-radius: 5px; margin-bottom: 20px; }
        h1 { color: #2c3e50; }
        h2 { color: #34495e; margin-top: 30px; }
        input, textarea { width: 100%; padding: 10px; margin: 10px 0; border: 1px solid #ddd; border-radius: 3px; }
        button { background: #3498db; color: white; padding: 10px 20px; border: none; border-radius: 3px; cursor: pointer; }
        button:hover { background: #2980b9; }
        .vuln { background: #fff3cd; padding: 10px; border-left: 4px solid #ffc107; margin: 10px 0; }
    </style>
</head>
<body>
    <div class="warning">
        <strong>⚠️ WARNING:</strong> This is an intentionally vulnerable application for security testing.
        DO NOT use in production!
    </div>

    <h1>XSS Testing Laboratory</h1>

    <div class="container">
        <h2>Test Endpoints</h2>
        <ul>
            <li><a href="/reflected">Reflected XSS Test</a></li>
            <li><a href="/stored">Stored XSS Test</a></li>
            <li><a href="/dom">DOM-based XSS Test</a></li>
            <li><a href="/search">Search (GET parameter)</a></li>
        </ul>
    </div>
</body>
</html>
    `);
});

// VULNERABILITY 1: Reflected XSS via GET parameter
app.get('/reflected', (req, res) => {
    const userInput = req.query.input || '';

    res.send(`
<!DOCTYPE html>
<html>
<head>
    <title>Reflected XSS Test</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 800px; margin: 50px auto; padding: 20px; }
        .vuln { background: #fff3cd; padding: 15px; border-left: 4px solid #ffc107; margin: 20px 0; }
    </style>
</head>
<body>
    <h1>Reflected XSS Test</h1>
    <div class="vuln">
        <strong>Vulnerability:</strong> User input is directly reflected without encoding
    </div>

    <form method="GET">
        <input type="text" name="input" placeholder="Enter text to reflect">
        <button type="submit">Submit</button>
    </form>

    <h2>Your input:</h2>
    <div>${userInput}</div>

    <p><a href="/">Back to home</a></p>
</body>
</html>
    `);
});

// VULNERABILITY 2: Stored XSS
app.get('/stored', (req, res) => {
    let commentsHtml = comments.map((comment, idx) =>
        `<div class="comment">
            <strong>User ${idx + 1}:</strong> ${comment}
        </div>`
    ).join('');

    res.send(`
<!DOCTYPE html>
<html>
<head>
    <title>Stored XSS Test</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 800px; margin: 50px auto; padding: 20px; }
        .vuln { background: #fff3cd; padding: 15px; border-left: 4px solid #ffc107; margin: 20px 0; }
        .comment { background: white; padding: 10px; margin: 10px 0; border: 1px solid #ddd; border-radius: 3px; }
        textarea { width: 100%; padding: 10px; margin: 10px 0; }
        button { background: #3498db; color: white; padding: 10px 20px; border: none; border-radius: 3px; cursor: pointer; }
    </style>
</head>
<body>
    <h1>Stored XSS Test (Comments)</h1>
    <div class="vuln">
        <strong>Vulnerability:</strong> Comments are stored and displayed without encoding
    </div>

    <h2>Post a Comment</h2>
    <form method="POST" action="/stored">
        <textarea name="comment" rows="3" placeholder="Enter your comment"></textarea>
        <button type="submit">Post Comment</button>
    </form>

    <h2>Comments</h2>
    ${commentsHtml || '<p>No comments yet</p>'}

    <p><a href="/">Back to home</a></p>
</body>
</html>
    `);
});

app.post('/stored', (req, res) => {
    const comment = req.body.comment;
    if (comment) {
        comments.push(comment);
    }
    res.redirect('/stored');
});

// VULNERABILITY 3: DOM-based XSS
app.get('/dom', (req, res) => {
    res.send(`
<!DOCTYPE html>
<html>
<head>
    <title>DOM-based XSS Test</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 800px; margin: 50px auto; padding: 20px; }
        .vuln { background: #fff3cd; padding: 15px; border-left: 4px solid #ffc107; margin: 20px 0; }
        #output { background: white; padding: 15px; margin: 20px 0; border: 1px solid #ddd; }
    </style>
</head>
<body>
    <h1>DOM-based XSS Test</h1>
    <div class="vuln">
        <strong>Vulnerability:</strong> URL hash is inserted into DOM using innerHTML
    </div>

    <p>Try: <code>#&lt;img src=x onerror=alert('XSS')&gt;</code></p>

    <h2>Output:</h2>
    <div id="output"></div>

    <script>
        // VULNERABLE: Using innerHTML with location.hash
        function displayHash() {
            const hash = location.hash.slice(1);
            if (hash) {
                document.getElementById('output').innerHTML = decodeURIComponent(hash);
            }
        }

        window.addEventListener('hashchange', displayHash);
        displayHash();
    </script>

    <p><a href="/">Back to home</a></p>
</body>
</html>
    `);
});

// VULNERABILITY 4: Search with GET parameter
app.get('/search', (req, res) => {
    const query = req.query.q || '';

    res.send(`
<!DOCTYPE html>
<html>
<head>
    <title>Search Test</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 800px; margin: 50px auto; padding: 20px; }
        .vuln { background: #fff3cd; padding: 15px; border-left: 4px solid #ffc107; margin: 20px 0; }
        input { padding: 10px; width: 70%; }
        button { padding: 10px 20px; background: #3498db; color: white; border: none; cursor: pointer; }
    </style>
</head>
<body>
    <h1>Search Page</h1>
    <div class="vuln">
        <strong>Vulnerability:</strong> Search query is reflected without encoding
    </div>

    <form method="GET">
        <input type="text" name="q" value="${query}" placeholder="Search...">
        <button type="submit">Search</button>
    </form>

    <div style="margin-top: 20px;">
        <h2>Search Results for: ${query}</h2>
        <p>No results found.</p>
    </div>

    <p><a href="/">Back to home</a></p>
</body>
</html>
    `);
});

// VULNERABILITY 5: JSON endpoint with JSONP callback
app.get('/api/user', (req, res) => {
    const callback = req.query.callback;
    const userData = {
        username: req.query.username || 'guest',
        role: 'user'
    };

    if (callback) {
        // VULNERABLE: Unvalidated JSONP callback
        res.set('Content-Type', 'application/javascript');
        res.send(`${callback}(${JSON.stringify(userData)})`);
    } else {
        res.json(userData);
    }
});

// Admin endpoint for resetting test data
app.post('/admin/reset', (req, res) => {
    comments = [];
    searchHistory = [];
    res.json({ message: 'Test data reset successfully' });
});

// Start server
app.listen(PORT, () => {
    console.log(`
╔════════════════════════════════════════════╗
║   XSS Testing Application                  ║
║   Running on http://localhost:${PORT}       ║
║                                            ║
║   ⚠️  WARNING: VULNERABLE BY DESIGN        ║
║   For authorized testing only!             ║
╚════════════════════════════════════════════╝
    `);
});
