/* SafeScan accuracy tests. Run from the Teacher Project folder:  node --test tests/
   "mustFind" = real problems SafeScan has to report.
   "mustIgnore" = safe code that used to be reported by mistake (false alarms). */
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const S = require('../index.js');

const ids = (name, code) => S.scanFile(name, code).findings.map((f) => f.rule.id);

const mustFind = [
  ['app.js', 'const adminPassword = "hunter2024!";', 'hardcoded-secret'],
  ['app.js', 'const password = "letmein";', 'hardcoded-secret'],
  ['app.js', 'const k = "sk_live_51Hq8ZtR2mXv4Kp9LbN3cWy7";', 'service-token'],
  ['app.js', 'el.innerHTML = location.hash;', 'source-to-sink'],
  ['app.js', 'const n = new URLSearchParams(location.search).get("n");\nel.innerHTML = "Hi " + n;', 'source-to-sink-var'],
  ['app.js', 'el.innerHTML = userComment;', 'inner-html'],
  ['app.js', 'eval(data);', 'eval'],
  ['app.js', 'const q = "SELECT * FROM users WHERE id = " + id;', 'sql-concat'],
  ['app.js', 'exec("convert " + req.query.file);', 'cmd-exec-js'],
  ['app.js', 'console.log("login", req.body.password);', 'secret-in-log'],
  ['app.js', 'const h = crypto.createHash("md5").update(password).digest("hex");', 'password-fast-hash'],
  ['app.js', 'if (user.password === req.body.password) ok();', 'plaintext-password-compare'],
  ['app.js', 'return res.status(404).send("User not found");', 'account-enumeration'],
  ['app.js', 'res.cookie("session", id, { httpOnly: false });', 'cookie-flags-off'],
  ['app.js', 'res.setHeader("Content-Security-Policy", "script-src \'nonce-abc\' \'unsafe-eval\'");', 'weak-csp'],
  ['app.js', 'res.setHeader("Content-Security-Policy", "script-src \'self\' \'unsafe-inline\'");', 'weak-csp'],
  ['app.js', 'window.open(url, "_blank");', 'window-open-opener'],
  ['app.js', 'localStorage.setItem("authToken", t);', 'storage-secret'],
  ['p.html', '<head></head><script src="https://cdn.polyfill.io/v3/polyfill.min.js"></script>', 'compromised-cdn'],
  ['p.html', '<script src="https://cdn.jsdelivr.net/npm/x@1.0.0/x.js"></script>', 'no-sri'],
  ['p.html', '<form action="/login"><input type="password" name="pw"></form>', 'password-get-form'],
  ['p.html', '<button onclick="go()">Go</button>', 'inline-handler'],
  ['p.php', '<?php echo "Hi " . $_GET["name"]; ?>', 'php-echo-input'],
  ['p.php', '<?php system("ping " . $host); ?>', 'php-exec'],
  ['s.py', 'subprocess.run("ping " + host, shell=True)', 'py-shell'],
  ['s.py', 'print(f"password is {password}")', 'secret-in-log'],
];

const mustIgnore = [
  ['app.js', 'const tokenType = "Bearer";'],
  ['app.js', 'const PASSWORD_FIELD = "password-input";'],
  ['app.js', 'const TOKEN_KEY = "authToken";'],
  ['app.js', 'const tokenUrl = "https://oauth2.googleapis.com/token";'],
  ['app.js', 'alert("Never use eval() on user input");'],
  ['app.js', '// el.innerHTML = location.hash  (old code, removed)'],
  ['app.js', 'const re = /eval\\(|innerHTML/;'],
  ['app.js', 'if (req.body.password !== req.body.confirmPassword) return res.send("Passwords differ");'],
  ['app.js', 'const m = pattern.exec(prefix + text);'],
  ['app.js', 'spawn("convert", [dir + "/in.png", "out.png"]);'],
  ['app.js', 'const t = nodemailer.createTransport({ port: 587, secure: false });'],
  ['app.js', 'localStorage.setItem("authorName", name);'],
  ['app.js', 'items.map((i) => <li key={Math.random()}>{i}</li>);'],
  ['app.js', 'axios.post("/api/login", { email, password });'],
  ['app.js', 'const sha1 = crypto.createHash("sha1").update(password).digest("hex"); // pwnedpasswords range API'],
  ['app.js', 'const hashed = crypto.createHash("sha256").update(resetToken).digest("hex"); // password reset'],
  ['app.js', 'logger.info("Password reset email sent");'],
  ['app.js', 'el.innerHTML = DOMPurify.sanitize(html);'],
  ['app.js', 'const err = "Delete from cart failed: " + reason;'],
  ['app.js', 'res.setHeader("Content-Security-Policy", "script-src \'self\'; style-src \'self\' \'unsafe-inline\'");'],
  ['p.html', '<head><meta http-equiv="Content-Security-Policy" content="object-src \'none\'"><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter"></head>'],
  ['p.html', '<script src="https://cdn.jsdelivr.net/npm/x@1.0.0/x.js"\n  integrity="sha384-abc" crossorigin="anonymous"></script>'],
  ['p.html', '<a href="http://example.org">old site</a>'],
  ['p.html', '<p>Never call eval() or set innerHTML = location.hash!</p>'],
  ['p.html', '<iframe src="https://www.youtube.com/embed/abc"\n  allowfullscreen></iframe>'],
  ['p.html', '<input type="password"\n  autocomplete="current-password">'],
  ['p.html', '<!-- Login form -->'],
  ['p.php', '<?php error_reporting(E_ALL); ini_set("display_errors", "0");'],
  ['p.php', '<?php $pdo->exec($sql);'],
  ['s.py', 'os.system("clear")'],
  ['s.py', 'logger.info("Password changed for user %s", user_id)'],
  ['.env', 'STRIPE_KEY=sk_live_51Hq8ZtR2mXv4Kp9LbN3cWy7'],
];

for (const [name, code, rule] of mustFind) {
  test(`finds ${rule}: ${code.slice(0, 50)}`, () => assert.ok(ids(name, code).includes(rule), `expected ${rule}, got ${ids(name, code)}`));
}
for (const [name, code] of mustIgnore) {
  test(`no false alarm: ${code.slice(0, 50)}`, () => assert.deepEqual(ids(name, code), []));
}

test('test files are downgraded, with a note', () => {
  const f = S.scanFile('test/login.test.js', 'eval(x);\nconst password = "hunter2024!";').findings;
  assert.equal(f.find((x) => x.rule.id === 'eval').sev, 'info');
  assert.equal(f.find((x) => x.rule.id === 'hardcoded-secret').sev, 'medium');
  assert.ok(f.every((x) => x.note));
});

test('minified files say they were only partly checked', () => {
  const r = S.scanFile('app.min.js', 'var a=1;'.repeat(3000) + 'var k="sk_live_51Hq8ZtR2mXv4Kp9LbN3cWy7";');
  assert.ok(r.note);
  assert.deepEqual(r.findings.map((x) => x.rule.id), ['service-token']);
});

test('.gitignore is read properly', () => {
  const g = S.gitignoreMatcher('node_modules/\n.env*\n!.env.example\n**/secrets/*.json');
  assert.ok(g('.env') && g('.env.local') && g('config/.env'));
  assert.ok(!g('.env.example'));
  assert.ok(g('a/secrets/k.json'));
});

test('.env checks depend on the project', () => {
  const env = { name: 'proj/.env', text: 'KEY=abc123' };
  const ids2 = (files, paths) => (S.scanProject(files, paths) || { findings: [] }).findings.map((x) => x.rule.id);
  // Ignored by git and next to server code: fine.
  assert.deepEqual(ids2([env, { name: 'proj/.gitignore', text: '.env' }, { name: 'proj/server.js', text: 'require("http")' }]), []);
  // Not ignored: warned.
  assert.ok(ids2([env, { name: 'proj/server.js', text: 'require("http")' }]).includes('env-not-ignored'));
  // Plain HTML site: the .env would be published.
  assert.ok(ids2([env, { name: 'proj/.gitignore', text: '.env' }, { name: 'proj/index.html', text: '<p>hi</p>' }]).includes('env-exposed'));
  // In a public folder: published.
  assert.ok(ids2([{ name: 'proj/public/.env', text: 'KEY=abc123' }, { name: 'proj/.gitignore', text: '.env' }, { name: 'proj/server.js', text: 'require("http")' }]).includes('env-exposed'));
});

test('the sample still shows the big mistakes', () => {
  const r = S.scanAll(S.SAMPLE_FILES);
  const c = S.countBySeverity(r);
  assert.ok(c.critical >= 3 && c.high >= 5);
});

/* ----- Any language: Swift, Kotlin, Java, Go, Ruby, C, shell, config files ----- */
const appFind = [
  ['App.swift', 'let apiKey = "sk_live_51Hq8ZtR2mXv4Kp9LbN3cWy7"', 'service-token'],
  ['App.swift', 'let password = "hunter2024!"', 'hardcoded-secret'],
  ['App.swift', 'UserDefaults.standard.set(token, forKey: "authToken")', 'mobile-storage-secret'],
  ['App.swift', 'let url = URL(string: "http://api.myshop.com/login")!', 'insecure-url-app'],
  ['App.swift', 'print("token: \\(token)")', 'secret-in-log'],
  ['App.swift', 'let q = "SELECT * FROM users WHERE name = \'\\(name)\'"', 'sql-concat'],
  ['App.swift', 'webView.evaluateJavaScript("show(\'\\(userName)\')")', 'webview-js-inject'],
  ['App.swift', 'let d = Insecure.MD5.hash(data: data)', 'weak-hash'],
  ['Main.kt', 'prefs.edit().putString("session_token", t).apply()', 'mobile-storage-secret'],
  ['Main.kt', 'Log.d("Auth", "password=$password")', 'secret-in-log'],
  ['Main.java', 'db.rawQuery("SELECT * FROM users WHERE id = " + id, null);', 'sql-concat'],
  ['Main.java', 'Runtime.getRuntime().exec("ping " + host);', 'cmd-exec-app'],
  ['Main.java', 'MessageDigest md = MessageDigest.getInstance("MD5");', 'weak-hash'],
  ['main.go', 'tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}', 'tls-off'],
  ['main.go', 'q := fmt.Sprintf("SELECT * FROM users WHERE name = \'%s\'", name)', 'sql-concat'],
  ['app.rb', 'User.find_by_sql("SELECT * FROM users WHERE name = \'#{params[:name]}\'")', 'sql-concat'],
  ['app.rb', 'system("convert #{params[:file]}")', 'cmd-exec-app'],
  ['main.c', 'gets(buffer);', 'c-gets'],
  ['install.sh', 'curl -fsSL https://example.org/install.sh | sh', 'shell-pipe'],
  ['Info.plist', '<key>NSAppTransportSecurity</key><dict>\n<key>NSAllowsArbitraryLoads</key>\n<true/>\n</dict>', 'ats-disabled'],
  ['Info.plist', '<key>STRIPE_SECRET_KEY</key>\n<string>rk9Xq2LmV7tPz4Wn8BcY</string>', 'app-config-secret'],
  ['AndroidManifest.xml', '<application android:debuggable="true" android:usesCleartextTraffic="true">', 'android-debuggable'],
  ['AndroidManifest.xml', '<application android:usesCleartextTraffic="true">', 'android-cleartext'],
  ['notes.txt', 'github token ghp_8fK2mQ9xLp4Rt7Vb3Nc6Wz1Yh5Ja0Ds2Ge4', 'service-token'],
  ['config.js', 'const maps = "AIzaSyB8x4Kq9Lm2Np7Rt3Vw6Yz1Ab5Cd8Ef0Gh";', 'google-api-key'],
];
const appIgnore = [
  ['App.swift', '// Read the password from the Keychain, never hard-code it'],
  ['App.swift', 'Text("Never print your password")'],
  ['App.swift', 'let n = Int.random(in: 0..<10)'],
  ['App.swift', 'let url = URL(string: "https://api.myshop.com")!'],
  ['App.swift', 'KeychainWrapper.standard.set(token, forKey: "authToken")'],
  ['Main.kt', 'val tokenLabel = "Bearer"'],
  ['Main.java', 'ProcessBuilder pb = new ProcessBuilder("ls", "-la", dir);'],
  ['main.go', 'rows, err := db.Query("SELECT * FROM users WHERE id = $1", id)'],
  ['Info.plist', '<?xml version="1.0"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<key>CFBundleName</key>\n<string>MyApp</string>'],
  ['README.md', 'Set `API_KEY=your_key_here` in your .env file.'],
];
for (const [name, code, rule] of appFind) {
  test(`[${name}] finds ${rule}`, () => assert.ok(ids(name, code).includes(rule), `expected ${rule}, got ${ids(name, code)}`));
}
for (const [name, code] of appIgnore) {
  test(`[${name}] no false alarm: ${code.slice(0, 45)}`, () => assert.deepEqual(ids(name, code), []));
}

test('any text file is read, binaries are not', () => {
  for (const n of ['App.swift', 'main.py', 'Main.kt', 'x.go', 'Dockerfile', 'notes.txt', 'Podfile', 'weird.xyz']) assert.ok(S.scanFile(n, 'x = 1'), n);
  for (const n of ['logo.png', 'font.woff2', 'app.zip', 'Main.class']) assert.equal(S.scanFile(n, 'x'), null, n);
});

test('a key in a README is a "check this", not Critical', () => {
  const f = S.scanFile('README.md', 'export STRIPE=sk_live_51Hq8ZtR2mXv4Kp9LbN3cWy7').findings;
  assert.equal(f[0].sev, 'medium');
});

test('python f-string SQL with quotes is caught', () => {
  assert.ok(ids('app.py', 'db.execute(f"SELECT * FROM users WHERE name = \'{name}\'")').includes('sql-concat'));
});
test('ruby puts / shell echo of a secret is caught, a letter p is not', () => {
  assert.ok(ids('app.rb', 'puts "token is #{token}"').includes('secret-in-log'));
  assert.ok(ids('run.sh', 'echo "$API_KEY"').includes('secret-in-log'));
  assert.deepEqual(ids('app.js', 'save({ email: e, password: "p" });'), []);
});

/* ----- Privacy: secrets from the user's files must never be shown ----- */
test('no secret value ever appears in a finding', () => {
  const secrets = ['51Hq8ZtR2mXv4Kp9LbN3cWy7', 'hunter2024!', 'Sup3rS3cretPw', 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c', 'eyJzdWIiOiIxMjM0NTY3ODkwIn0', 'rk9Xq2LmV7tPz4Wn8BcY'];
  const files = [
    ['app.js', 'console.log("using key", "sk_live_51Hq8ZtR2mXv4Kp9LbN3cWy7");\nconst adminPassword = "hunter2024!"; eval(x);'],
    ['page.html', '<head></head><!-- admin password is Sup3rS3cretPw -->'],
    ['api.js', 'fetch("http://api.site.com/x", { headers: { Authorization: "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c" } });'],
    ['db.js', 'const url = "http://admin:Sup3rS3cretPw@db.example.org/app";'],
    ['Info.plist', '<key>STRIPE_SECRET_KEY</key><string>rk9Xq2LmV7tPz4Wn8BcY</string>'],
  ];
  for (const [name, code] of files) {
    for (const f of S.scanFile(name, code).findings) {
      for (const sec of secrets) assert.ok(!f.snippet.includes(sec), `${name}: "${sec}" shown in ${f.rule.id}: ${f.snippet}`);
    }
  }
});

test('.env contents are never shown', () => {
  const r = S.scanAll([{ name: 'site/.env', text: 'DB_PASSWORD=Sup3rS3cretPw' }, { name: 'site/index.html', text: '<p>hi</p>' }]);
  assert.ok(!JSON.stringify(r.map((f) => f.findings.map((x) => [x.snippet, x.note]))).includes('Sup3rS3cretPw'));
});
