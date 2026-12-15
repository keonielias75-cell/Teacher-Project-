# SafeScan: website security checker

Drop in your website's code (HTML, CSS, JavaScript, Swift, Python and more). SafeScan finds
security mistakes and explains how to fix each one. Your code never leaves your computer.

## Run it (no installs, no keys: needs Node.js 20.12 or newer)

```bash
npm start          # starts the SafeScan API → open http://localhost:8080
npm run demo       # SafeScan API + Facebook / Instagram / Reddit clients (sample data without keys)
npm test           # 109 automated tests
```

You can also just double-click `index.html`. It then runs in **offline mode** with the same
checks in the browser. The dot under the dropzone shows which mode you are in:
green = SafeScan API connected, yellow = offline mode.

## The SafeScan API (`API/server.js`)

| Route | What it does |
|---|---|
| `GET /api/health` | Is the API running? Version and number of checks |
| `GET /api/rules` | Every security check, with why it matters and how to fix it |
| `POST /api/scan` | Send `{ "files": [ { "name": "index.html", "text": "..." } ] }`, get the report back |

Example:

```bash
curl -X POST http://localhost:8080/api/scan -H "Content-Type: application/json" \
  -d '{"files":[{"name":"app.js","text":"document.body.innerHTML = location.hash"}]}'
```

The API protects itself the way the CyberSecurity page recommends. It:

- only listens on this computer (127.0.0.1);
- checks the Host and Origin headers, so other websites can't use it;
- has size limits, a rate limit and security headers (CSP, nosniff, frame blocking);
- never serves `.env`, server code or tests;
- never logs the code it scans.

## Social media clients (`API/facebook.js`, `instagram.js`, `reddit.js`)

Copy `API/.env.example` to `API/.env` and fill in your keys to use real accounts.
`API/.env` is in `.gitignore`: never upload it.
