/* =====================================================================
   SafeScan — a pattern-based security checker that runs in the browser.
   Nothing is uploaded: files are read locally with the File API.
   ===================================================================== */
'use strict';

/* ---------------------------------------------------------------------
   1. Severity levels
   --------------------------------------------------------------------- */
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_INFO = {
  critical: { label: 'Critical', weight: 25 },
  high:     { label: 'High',     weight: 12 },
  medium:   { label: 'Medium',   weight: 5 },
  low:      { label: 'Low',      weight: 2 },
  info:     { label: 'Tip',      weight: 0 },
};

/* ---------------------------------------------------------------------
   2. Which files we read
   --------------------------------------------------------------------- */
const EXT_LANG = {
  html: 'html', htm: 'html', vue: 'html', svelte: 'html', ejs: 'html', hbs: 'html', erb: 'html',
  js: 'js', mjs: 'js', cjs: 'js', jsx: 'js', ts: 'js', tsx: 'js', mts: 'js', cts: 'js',
  css: 'css', scss: 'css', sass: 'css', less: 'css',
  php: 'php', phtml: 'php',
  py: 'py', pyw: 'py', pyi: 'py',
  json: 'json', ipynb: 'json',
  swift: 'swift',
  kt: 'kotlin', kts: 'kotlin',
  java: 'java', groovy: 'java', gradle: 'java', scala: 'java',
  c: 'c', h: 'c', cc: 'c', cpp: 'c', cxx: 'c', hpp: 'c', hh: 'c', ino: 'c',
  m: 'objc', mm: 'objc',
  cs: 'csharp',
  go: 'go',
  rs: 'rust',
  dart: 'dart',
  rb: 'ruby', rake: 'ruby',
  sh: 'shell', bash: 'shell', zsh: 'shell', fish: 'shell', command: 'shell',
  sql: 'sql',
  xml: 'xml', plist: 'xml', xib: 'xml', storyboard: 'xml', entitlements: 'xml', csproj: 'xml', svg: 'xml',
  yml: 'config', yaml: 'config', toml: 'config', ini: 'config', cfg: 'config', conf: 'config', properties: 'config',
};
/** Languages for apps and servers (not web pages). */
const APP_LANGS = ['swift', 'kotlin', 'java', 'c', 'objc', 'csharp', 'go', 'rust', 'dart', 'ruby', 'shell'];
/** Files that are never text: skipped without being opened. */
const BINARY_EXT = new Set(('png jpg jpeg gif webp bmp ico icns tif tiff psd heic avif pdf zip gz tgz bz2 xz 7z rar dmg pkg iso exe dll so dylib a o obj class jar war aar apk ipa aab ' +
  'mp3 mp4 m4a wav ogg flac aac mov avi mkv webm woff woff2 ttf otf eot sqlite sqlite3 db realm car mlmodel mlpackage pyc pyo wasm bin dat lockb xcuserstate nib keystore jks p12 mobileprovision').split(' '));
const SKIP_DIRS = ['node_modules', '.git', 'vendor', '__pycache__', '.venv', 'venv', 'Pods', 'Carthage', 'DerivedData', '.build', '.gradle', 'target', 'xcuserdata', '.dart_tool'];
const MAX_FILE_BYTES = 2 * 1024 * 1024; // 2 MB
const MAX_FILES = 800;

function langOf(path) {
  const name = path.split('/').pop().toLowerCase();
  if (/^\.env(\..+)?$/.test(name)) return 'env';
  if (name === '.gitignore') return 'gitignore';
  if (name === '.htaccess' || name === '_headers') return 'config';
  if (/^(?:dockerfile|makefile|procfile|podfile|gemfile|fastfile|appfile|brewfile|vagrantfile|jenkinsfile)$/.test(name)) return 'text';
  const ext = name.includes('.') ? name.split('.').pop() : '';
  if (BINARY_EXT.has(ext)) return null;
  // Anything else is read as plain text and checked for leaked keys and passwords.
  return EXT_LANG[ext] || 'text';
}

/** True if the text looks like a binary file (images, compiled code…) that slipped through. */
function looksBinary(text) {
  return text.slice(0, 8000).includes('\u0000');
}

function isSkippedPath(path) {
  return path.split('/').some((part) => SKIP_DIRS.includes(part));
}

/** Test code is never sent to visitors, so problems there matter much less. */
const TEST_PATH = /(?:^|\/)(?:tests?|__tests__|specs?|fixtures?|mocks?|__mocks__|e2e)\/|\.(?:test|spec)\.[cm]?[jt]sx?$|(?:^|\/)test_[^/]*\.py$|_test\.py$/i;
function isTestPath(path) { return TEST_PATH.test(path); }

/* ---------------------------------------------------------------------
   3. Reading code the way a computer does
      Each file gets two extra "views" with exactly the same line lengths:
      - nc (no comments): comments, and plain text between HTML tags, blanked
      - co (code only):   the same, plus the inside of strings and regexes
      Rules about risky *code* read the code-only view, so words inside
      messages, comments or regexes ("never use eval()") don't cause alarms.
   --------------------------------------------------------------------- */
const JS_WORDS_BEFORE_REGEX = new Set(['return', 'typeof', 'case', 'do', 'else', 'in', 'of', 'void', 'delete', 'throw', 'yield', 'await', 'new', 'instanceof']);

function blank(arr, from, to) {
  for (let i = from; i < to; i++) if (arr[i] !== '\n' && arr[i] !== '\r') arr[i] = ' ';
}

function scanJsRange(t, start, end, nc, co) {
  function lineEnd(i) { const j = t.indexOf('\n', i); return j === -1 || j > end ? end : j; }
  function quoted(i, q) {
    let j = i + 1;
    while (j < end) {
      const ch = t[j];
      if (ch === '\\') { j += 2; continue; }
      if (ch === q) { blank(co, i + 1, j); return j + 1; }
      if (ch === '\n') break;
      j++;
    }
    j = Math.min(j, end);
    blank(co, i + 1, j);
    return j;
  }
  function regex(i) {
    let j = i + 1, cls = false;
    while (j < end) {
      const ch = t[j];
      if (ch === '\n') return 0;
      if (ch === '\\') { j += 2; continue; }
      if (ch === '[') cls = true;
      else if (ch === ']') cls = false;
      else if (ch === '/' && !cls) {
        if (j === i + 1) return 0;
        blank(nc, i + 1, j); blank(co, i + 1, j);
        j++;
        while (j < end && /[a-z]/i.test(t[j])) j++;
        return j;
      }
      j++;
    }
    return 0;
  }
  function template(i) {
    let j = i + 1, seg = j;
    while (j < end) {
      const ch = t[j];
      if (ch === '\\') { j += 2; continue; }
      if (ch === '`') { blank(co, seg, j); return j + 1; }
      if (ch === '$' && t[j + 1] === '{') { blank(co, seg, j); j = code(j + 2, true); seg = j; continue; }
      j++;
    }
    blank(co, seg, end);
    return end;
  }
  function code(i, untilBrace) {
    let depth = 0, prev = '';
    while (i < end) {
      const c = t[i], n = t[i + 1];
      if (c === '/' && n === '/') { const j = lineEnd(i); blank(nc, i, j); blank(co, i, j); i = j; continue; }
      if (c === '/' && n === '*') {
        let j = t.indexOf('*/', i + 2);
        j = j === -1 || j + 2 > end ? end : j + 2;
        blank(nc, i, j); blank(co, i, j); i = j; continue;
      }
      if (c === '"' || c === "'") { i = quoted(i, c); prev = 'a'; continue; }
      if (c === '`') { i = template(i); prev = 'a'; continue; }
      if (c === '/' && (prev === '' || '(,=:[!&|?{};+-*%<>~^'.includes(prev))) {
        const j = regex(i);
        if (j) { i = j; prev = 'a'; continue; }
      }
      if (/[\w$]/.test(c)) {
        let j = i + 1;
        while (j < end && /[\w$]/.test(t[j])) j++;
        prev = JS_WORDS_BEFORE_REGEX.has(t.slice(i, j)) ? '(' : 'a';
        i = j; continue;
      }
      if (c === '{') depth++;
      else if (c === '}') { if (untilBrace && depth === 0) return i + 1; depth--; }
      if (!/\s/.test(c)) prev = c === ')' || c === ']' ? 'a' : c;
      i++;
    }
    return i;
  }
  code(start, false);
}

function blankHtmlComments(t, from, to, nc, co) {
  let i = t.indexOf('<!--', from);
  while (i !== -1 && i < to) {
    let j = t.indexOf('-->', i + 4);
    j = j === -1 || j + 3 > to ? to : j + 3;
    blank(nc, i, j); blank(co, i, j);
    i = t.indexOf('<!--', j);
  }
}

function scanHtml(t, nc, co) {
  const lower = t.toLowerCase();
  const end = t.length;
  let i = 0, textStart = 0;
  while (i < end) {
    if (t.startsWith('<!--', i)) {
      blank(nc, textStart, i); blank(co, textStart, i);
      let j = t.indexOf('-->', i + 4);
      j = j === -1 ? end : j + 3;
      blank(nc, i, j); blank(co, i, j);
      i = textStart = j; continue;
    }
    if (t[i] === '<' && /[a-zA-Z/!?]/.test(t[i + 1] || '')) {
      blank(nc, textStart, i); blank(co, textStart, i); // text between tags is never code
      let j = i + 1, q = '';
      while (j < end) {
        const ch = t[j];
        if (q) { if (ch === q) q = ''; } else if (ch === '"' || ch === "'") q = ch; else if (ch === '>') break;
        j++;
      }
      j = Math.min(j + 1, end);
      const tag = t.slice(i, j);
      i = textStart = j;
      const m = /^<(script|style|textarea)\b/i.exec(tag);
      if (m) {
        const name = m[1].toLowerCase();
        const close = lower.indexOf('</' + name, j);
        const stop = close === -1 ? end : close;
        const typeM = /\btype\s*=\s*["']?([\w/+.-]+)/i.exec(tag);
        const isJs = !typeM || /^(?:module|text\/javascript|application\/javascript)$/i.test(typeM[1]);
        if (name === 'script' && isJs) scanJsRange(t, j, stop, nc, co);
        else if (name === 'textarea') { blank(nc, j, stop); blank(co, j, stop); }
        i = textStart = stop;
      }
      continue;
    }
    i++;
  }
  blank(nc, textStart, end); blank(co, textStart, end);
}

function scanPhp(t, nc, co) {
  const end = t.length;
  let i = 0;
  while (i < end) {
    const open = t.indexOf('<?', i);
    blankHtmlComments(t, i, open === -1 ? end : open, nc, co);
    if (open === -1) return;
    let j = open + 2;
    if (t.startsWith('php', j)) j += 3; else if (t[j] === '=') j++;
    while (j < end) {
      const c = t[j], n = t[j + 1];
      if (c === '?' && n === '>') { j += 2; break; }
      if ((c === '/' && n === '/') || (c === '#' && n !== '[')) {
        let k = j;
        while (k < end && t[k] !== '\n' && !(t[k] === '?' && t[k + 1] === '>')) k++;
        blank(nc, j, k); blank(co, j, k); j = k; continue;
      }
      if (c === '/' && n === '*') {
        let k = t.indexOf('*/', j + 2);
        k = k === -1 ? end : k + 2;
        blank(nc, j, k); blank(co, j, k); j = k; continue;
      }
      if (c === '"' || c === "'") {
        let k = j + 1;
        while (k < end && t[k] !== c) k += t[k] === '\\' ? 2 : 1;
        k = Math.min(k, end);
        blank(co, j + 1, k); j = k + 1; continue;
      }
      j++;
    }
    i = j;
  }
}

function scanPy(t, nc, co) {
  const end = t.length;
  let i = 0;
  while (i < end) {
    const c = t[i];
    if (c === '#') {
      let j = t.indexOf('\n', i); if (j === -1) j = end;
      blank(nc, i, j); blank(co, i, j); i = j; continue;
    }
    if (c === '"' || c === "'") {
      if (t.startsWith(c.repeat(3), i)) {
        let j = t.indexOf(c.repeat(3), i + 3); j = j === -1 ? end : j;
        const lineStart = t.lastIndexOf('\n', i) + 1;
        const docstring = !t.slice(lineStart, i).trim(); // a string on its own line is a comment
        blank(co, i + 3, j);
        if (docstring) blank(nc, i, Math.min(j + 3, end));
        i = Math.min(j + 3, end); continue;
      }
      let j = i + 1;
      while (j < end && t[j] !== c && t[j] !== '\n') j += t[j] === '\\' ? 2 : 1;
      j = Math.min(j, end);
      blank(co, i + 1, j); i = j + 1; continue;
    }
    i++;
  }
}

/** C-style languages: Swift, Kotlin, Java, C/C++, C#, Go, Rust, Dart, Objective-C. */
function scanCLike(t, nc, co) {
  const end = t.length;
  let i = 0;
  while (i < end) {
    const c = t[i], n = t[i + 1];
    if (c === '/' && n === '/') { let j = t.indexOf('\n', i); if (j === -1) j = end; blank(nc, i, j); blank(co, i, j); i = j; continue; }
    if (c === '/' && n === '*') { let j = t.indexOf('*/', i + 2); j = j === -1 ? end : j + 2; blank(nc, i, j); blank(co, i, j); i = j; continue; }
    if (c === '"' && t.startsWith('"""', i)) { let j = t.indexOf('"""', i + 3); j = j === -1 ? end : j; blank(co, i + 3, j); i = Math.min(j + 3, end); continue; }
    if (c === '"') {
      let j = i + 1;
      while (j < end && t[j] !== '"' && t[j] !== '\n') j += t[j] === '\\' ? 2 : 1;
      j = Math.min(j, end); blank(co, i + 1, j); i = j + 1; continue;
    }
    if (c === '`') { let j = t.indexOf('`', i + 1); j = j === -1 ? end : j; blank(co, i + 1, j); i = j + 1; continue; } // Go raw strings
    if (c === "'") { const m = /^'(?:\\.[^']{0,8}|[^'\\\n])'/.exec(t.slice(i, i + 12)); if (m) { blank(co, i + 1, i + m[0].length - 1); i += m[0].length; continue; } }
    i++;
  }
}

/** Ruby and shell scripts: # comments, '…' and "…" strings. */
function scanHashLang(t, nc, co) {
  const end = t.length;
  let i = 0;
  while (i < end) {
    const c = t[i];
    if (c === '#' && (i === 0 || /\s/.test(t[i - 1]))) { let j = t.indexOf('\n', i); if (j === -1) j = end; blank(nc, i, j); blank(co, i, j); i = j; continue; }
    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < end && t[j] !== c && t[j] !== '\n') j += t[j] === '\\' && c === '"' ? 2 : 1;
      j = Math.min(j, end); blank(co, i + 1, j); i = j + 1; continue;
    }
    i++;
  }
}

function makeViews(text, lang) {
  const nc = text.split(''), co = text.split('');
  if (lang === 'js') scanJsRange(text, 0, text.length, nc, co);
  else if (lang === 'html') scanHtml(text, nc, co);
  else if (lang === 'php') scanPhp(text, nc, co);
  else if (lang === 'py') scanPy(text, nc, co);
  else if (['swift', 'kotlin', 'java', 'c', 'objc', 'csharp', 'go', 'rust', 'dart'].includes(lang)) scanCLike(text, nc, co);
  else if (lang === 'ruby' || lang === 'shell') scanHashLang(text, nc, co);
  else if (lang === 'css') {
    let i = text.indexOf('/*');
    while (i !== -1) { let j = text.indexOf('*/', i + 2); j = j === -1 ? text.length : j + 2; blank(nc, i, j); blank(co, i, j); i = text.indexOf('/*', j); }
  }
  const ncText = nc.join(''), coText = co.join('');
  return { ncText, coText, nc: ncText.split(/\r?\n/), co: coText.split(/\r?\n/) };
}

/* ---------------------------------------------------------------------
   4. Helpers that cut down on false alarms
   --------------------------------------------------------------------- */
const WEB = ['js', 'html'];
const PLACEHOLDER = /(your|example|changeme|change_me|xxx|\*\*\*|placeholder|dummy|sample|<[^>]*>|\$\{|process\.env|os\.environ|getenv|import\.meta\.env|todo|redacted)/i;
const FAKE_VALUE = /(.)\1{5,}|abcdef|bcdefg|123456|234567|qwerty|test|fake|demo|lorem/i;
const SANITIZED = /DOMPurify\.sanitize|sanitizeHtml|sanitize\(|escapeHtml|escapeHTML|he\.encode|encodeURIComponent/;

function looksFake(v) { return PLACEHOLDER.test(v) || FAKE_VALUE.test(v); }

/** Is this quoted value really a secret, or just a label / name / URL? */
function looksLikeSecret(key, val) {
  if (looksFake(val)) return false;
  if (/^(?:text|password|hidden|email|submit|string|number|boolean|bearer|basic|null|undefined|true|false|none|required|current-password|new-password|one-time-code)$/i.test(val)) return false;
  if (/^(?:[a-z][a-z0-9+.-]*:\/\/|\/|\.{1,2}\/|#|\.[a-z])/i.test(val)) return false;           // URL, path or CSS selector
  if (/\.(?:m?js|css|html?|json|png|jpe?g|gif|svg|php|py|txt|md)$/i.test(val)) return false;  // a file name
  if ((val.match(/[\\^$()[\]{}*+?|]/g) || []).length >= 3) return false;                      // a regex
  const identifier = /^[a-z]+(?:[-_.][a-z]+)+$/i.test(val) ||  // password-input, csrf_token, X-API-Key
    /^[a-z]+(?:[A-Z][a-z]*)+$/.test(val) ||                     // authToken
    /^[A-Z]+(?:_[A-Z0-9]+)+$/.test(val);                        // ACCESS_TOKEN
  if (identifier) return false;
  const name = key.toLowerCase().replace(/[^a-z]/g, '');
  if (/(?:apikey|secret|secretkey|token|password|passwd|pwd|privatekey|accesskey|clientsecret|authkey)$/.test(name)) return true;
  // Names like tokenType / passwordLabel usually hold labels: only flag values that look random.
  return /\d/.test(val) && /[a-z]/i.test(val) && val.length >= 8;
}

/** Does any line within `radius` lines of this one match? */
function nearby(info, re, radius) {
  const from = Math.max(0, info.i - radius);
  return re.test(info.ctx.lines.slice(from, info.i + radius + 1).join('\n'));
}

function cspIsWeak(line) {
  const m = /Content-Security-Policy["']?\s*(?:[:,]|["']?\s*content\s*=)\s*["'`]?(.*)$/i.exec(line);
  if (!m || !/-src\b/.test(m[1])) return false;
  const policy = m[1];
  if (/'unsafe-eval'/.test(policy)) return true; // a nonce does NOT switch unsafe-eval off
  const script = /script-src(?!-attr)[^;]*/i.exec(policy) || /default-src[^;]*/i.exec(policy);
  return !!script && /'unsafe-inline'/.test(script[0]) && !/'nonce-|'sha(?:256|384|512)-|'strict-dynamic'/.test(script[0]);
}

function escapeRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

/* ---------------------------------------------------------------------
   5. Rules that are checked one line at a time
      langs:  which file types the rule applies to ('*' = all code files)
      re:     the risky pattern
      view:   'raw' (every character), 'strings' (comments removed) or
              the default, code only (comments, text and strings removed)
      when:   optional extra test to cut down on false alarms
      secret: true → the matched value is hidden in the report
   --------------------------------------------------------------------- */
const LINE_RULES = [
  /* ----- Secrets ----- */
  {
    id: 'private-key', sev: 'critical', langs: '*', view: 'raw', secret: true,
    re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY/,
    title: 'Private key written in your code',
    why: 'A private key is like the master key to a server or account. Anyone who downloads your site can copy it.',
    fix: 'Delete it from the file, create a new key (the old one is now public), and load it from a secret store or environment variable on the server.',
  },
  {
    id: 'aws-key', sev: 'critical', langs: '*', view: 'raw', secret: true,
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
    when: (l, m) => !/EXAMPLE/.test(m[0]),
    title: 'Amazon (AWS) access key in your code',
    why: 'Bots scan websites and GitHub for AWS keys within minutes and use them to run up huge bills.',
    fix: 'Deactivate this key in the AWS console right away, make a new one, and keep it only on the server in an environment variable.',
  },
  {
    id: 'service-token', sev: 'critical', langs: '*', view: 'raw', secret: true,
    re: /\b(?:sk_live_[0-9a-zA-Z]{16,}|rk_live_[0-9a-zA-Z]{16,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})/,
    when: (l, m) => !looksFake(m[0]) && (!/^sk-/.test(m[0]) || (/\d/.test(m[0]) && /[A-Z]/.test(m[0]))),
    title: 'API token for a real service (Stripe, OpenAI, GitHub, Google, Slack…)',
    why: 'Anyone who sees this token can use the service as you: spend your money, read your data or delete things.',
    fix: 'Revoke the token in that service\'s dashboard, make a new one, and only use it from server code that reads it from an environment variable.',
    real: 'Google and Meta pay bug bounty hunters to find leaked keys before criminals do. Google paid a record $17.1M in 2025.',
  },
  {
    id: 'google-api-key', sev: 'medium', langs: '*', view: 'raw', secret: true,
    re: /\bAIza[0-9A-Za-z_-]{35}\b/,
    when: (l, m) => !looksFake(m[0]),
    title: 'Google API key in your code (check it is restricted)',
    why: 'Google Maps and Firebase keys are meant to sit in websites and apps, but only if they are restricted. An unrestricted key can be copied and used to run up your bill or call other Google APIs (such as Gemini) as you.',
    fix: 'In Google Cloud Console → Credentials, restrict this key to your website / app ID and to only the APIs it needs. Keys for paid or AI APIs (like Gemini) belong on your server, never in the app.',
  },
  {
    id: 'hardcoded-secret', sev: 'critical', langs: '*', view: 'raw', secret: true,
    re: /\b([A-Za-z_$-]*(?:api[_-]?key|apikey|secret|token|passw(?:or)?d|passwd|pwd|private[_-]?key|access[_-]?key|client[_-]?secret|auth[_-]?key)[A-Za-z0-9_$-]*)["']?\s*[:=]\s*["'`]([^"'`\s]{6,})["'`]/i,
    when: (l, m) => looksLikeSecret(m[1], m[2]),
    title: 'Password or secret key typed straight into the code',
    why: 'Code sent to a browser can be read by anyone with "View Source". Code pushed to GitHub can be read by the whole world.',
    fix: 'Move the value into a server-side environment variable (for example a .env file that is listed in .gitignore) and change the password, because it has already been exposed.',
    real: 'In 2019 Facebook found hundreds of millions of passwords readable by 20,000+ staff in internal systems. Ireland\'s regulator fined Meta €91M for it in 2024.',
  },

  /* ----- Cross-site scripting (XSS) ----- */
  {
    id: 'source-to-sink', sev: 'critical', langs: WEB,
    re: /(?:location\.(?:hash|search|href)|document\.(?:URL|documentURI|referrer)|window\.name|URLSearchParams|searchParams\.get\s*\().*(?:\.(?:innerHTML|outerHTML)\s*\+?=(?!=)|document\.write|insertAdjacentHTML|(?:^|[^.\w$])eval\s*\()|(?:\.(?:innerHTML|outerHTML)\s*\+?=(?!=)|document\.write(?:ln)?\s*\(|insertAdjacentHTML\s*\(|(?:^|[^.\w$])eval\s*\().*(?:location\.(?:hash|search|href)|document\.(?:URL|documentURI|referrer)|window\.name|URLSearchParams|searchParams\.get\s*\()/,
    when: (l) => !SANITIZED.test(l),
    title: 'Text from the web address goes straight into the page',
    why: 'An attacker can send someone a link like yoursite.com/#<img src=x onerror=…> and their code will run on your site, stealing logins or cookies.',
    fix: 'Never put URL data into innerHTML, eval or document.write. Use element.textContent = value instead, or check the value against a list of allowed values first.',
    real: 'In 2020 Check Point found an XSS bug on TikTok\'s website that could have been used to take over accounts.',
  },
  {
    id: 'inner-html', sev: 'medium', langs: WEB,
    re: /\.(?:innerHTML|outerHTML)\s*\+?=(?!=)/,
    when: (l) => !SANITIZED.test(l) && !/\.(?:innerHTML|outerHTML)\s*\+?=\s*(?:(["'])(?:(?!\1).)*\1|`[^`$]*`)\s*;?\s*$/.test(l),
    title: 'innerHTML is filled with changing data',
    why: 'If any part of that data came from a user (a form, a URL, a database), it can contain a <script> or onerror= that runs as code. This is called Cross-Site Scripting (XSS).',
    fix: 'Use element.textContent = value for plain text. If you really need HTML, build it with document.createElement(), or clean it with a library such as DOMPurify first.',
    real: 'Google switched to Trusted Types + a strict Content-Security-Policy (YouTube uses it today) because XSS was one of the most-reported bug types in its bug bounty.',
  },
  {
    id: 'insert-adjacent', sev: 'medium', langs: WEB,
    re: /\.insertAdjacentHTML\s*\(/,
    when: (l) => !SANITIZED.test(l) && !/insertAdjacentHTML\s*\(\s*["'][^"']+["']\s*,\s*(["'])(?:(?!\1).)*\1\s*\)/.test(l),
    title: 'insertAdjacentHTML is used with changing data',
    why: 'It works just like innerHTML: user-supplied text can turn into running code (XSS).',
    fix: 'Use insertAdjacentText(), or create elements with document.createElement() and set their textContent.',
  },
  {
    id: 'document-write', sev: 'medium', langs: WEB,
    re: /\bdocument\.write(?:ln)?\s*\(/,
    title: 'document.write() is used',
    why: 'document.write is old, slows the page down, and is an easy way to accidentally inject attacker HTML.',
    fix: 'Create elements with document.createElement() and add them with appendChild(), using textContent for any text.',
  },
  {
    id: 'eval', sev: 'high', langs: ['js', 'html', 'php', 'py', 'ruby'],
    re: /(?:^|[^.\w$])eval\s*\(/,
    title: 'eval() runs text as code',
    why: 'If a hacker can control any part of that text, they can run any code they want on your site or server.',
    fix: 'Remove eval. Use JSON.parse() for data (json.loads in Python), or a lookup object / if-statements to choose what to do.',
  },
  {
    id: 'new-function', sev: 'high', langs: WEB,
    re: /\bnew\s+Function\s*\(/,
    title: 'new Function() turns text into code',
    why: 'This is eval() in disguise: whoever controls the text controls your page.',
    fix: 'Write the logic as a normal function instead of building it from a string.',
  },
  {
    id: 'timer-string', sev: 'medium', langs: WEB,
    re: /\bset(?:Timeout|Interval)\s*\(\s*["'`]/,
    title: 'setTimeout / setInterval is given a string',
    why: 'When you pass a string, the browser runs it with eval(), with all the same risks.',
    fix: 'Pass a function instead: setTimeout(() => doThing(), 1000).',
  },
  {
    id: 'jquery-html', sev: 'medium', langs: WEB,
    re: /\$\([^)]*\)\s*\.html\s*\(\s*(?![\s"'`)])|\$\([^)]*\)\s*\.(?:append|prepend|after|before|replaceWith)\s*\([^;]*(?:\+|\$\{)/,
    when: (l) => !SANITIZED.test(l),
    title: 'jQuery inserts HTML built from a variable',
    why: 'jQuery .html() / .append() treat strings as HTML, so user text inside them can run as code.',
    fix: 'Use .text(value) for plain text, or build elements with $("<div>").text(value).',
  },
  {
    id: 'react-dangerous', sev: 'medium', langs: WEB,
    re: /dangerouslySetInnerHTML/,
    when: (l) => !SANITIZED.test(l),
    title: 'React dangerouslySetInnerHTML is used',
    why: 'React normally protects you from XSS. This switch turns that protection off.',
    fix: 'Render the text as normal JSX ({value}), or clean the HTML with DOMPurify before passing it in.',
  },
  {
    id: 'javascript-url', sev: 'medium', langs: WEB, view: 'strings',
    re: /(?:href|src|action|location(?:\.href)?)\s*=\s*["'`]?\s*javascript:/i,
    when: (l) => !/javascript:\s*void\s*\(?0\)?/i.test(l),
    title: 'A javascript: link is used',
    why: 'javascript: links are blocked by good security policies and are a common way to sneak in XSS.',
    fix: 'Use a <button> with addEventListener("click", …) in your JS file instead.',
  },

  /* ----- Browser storage & messaging ----- */
  {
    id: 'storage-secret', sev: 'medium', langs: WEB, view: 'strings',
    re: /(?:localStorage|sessionStorage)\s*(?:\.setItem\s*\(\s*["'`][^"'`]*(?:token|passw|secret|jwt|session|auth(?!or)|credit_?card|card_?num|cvv)|\[\s*["'`][^"'`]*(?:token|passw|secret|jwt|session|auth(?!or))[^"'`]*["'`]\s*\]\s*=(?!=)|\.(?:token|password|secret|jwt|session|auth(?!or))\w*\s*=(?!=))/i,
    title: 'Login token or password saved in localStorage',
    why: 'Any script on the page (including one injected by an XSS bug or a bad ad) can read localStorage and steal the session.',
    fix: 'Let the server keep the session in a cookie marked HttpOnly, Secure and SameSite. Never store passwords in the browser at all.',
    real: 'TikTok and X keep login sessions in HttpOnly cookies plus separate anti-CSRF tokens (tt_csrf_token, ct0) instead of in localStorage.',
  },
  {
    id: 'js-cookie', sev: 'medium', langs: WEB,
    re: /\bdocument\.cookie\s*=(?!=)/,
    when: (l, m, info) => /token|session|auth(?!or)|jwt|\bsid\b|login|user_?id/i.test(info.nc),
    title: 'Login cookie is set from JavaScript',
    why: 'Cookies made by JavaScript can never be HttpOnly, so an XSS bug can read them and steal the login.',
    fix: 'Set login/session cookies from the server with the HttpOnly; Secure; SameSite=Lax flags. Keep JS cookies for harmless settings only.',
  },
  {
    id: 'postmessage-star', sev: 'medium', langs: WEB, view: 'strings',
    re: /\.postMessage\s*\([^)]*,\s*["'`]\*["'`]\s*\)/,
    title: 'postMessage sends data to "*" (any website)',
    why: 'If the other window has been navigated to an attacker\'s page, they receive your message.',
    fix: 'Replace "*" with the exact site you mean, e.g. "https://example.com".',
  },
  {
    id: 'weak-random', sev: 'low', langs: ['js', 'html', 'php', 'py', 'java', 'kotlin', 'csharp', 'c', 'ruby'],
    re: /(?:Math\.random\(\)|\brand\(|\bmt_rand\(|\brandom\.(?:random|randint|choice)\(|new\s+(?:java\.util\.)?Random\s*\(|new\s+System\.Random\s*\(|\bRandom\.next\w*\()/,
    when: (l, m, info) => /token|passw|secret|api_?key|otp|salt|session|nonce|reset|verif|csrf|auth(?!or)|(?:verification|reset|auth|login|otp|invite|promo|coupon|access)_?code/i.test(info.raw),
    title: 'Guessable random numbers used for something secret',
    why: 'Math.random() / rand() / random.random() are predictable. Attackers can guess tokens, reset codes or passwords made with them.',
    fix: 'Use crypto.getRandomValues() or crypto.randomUUID() in JS, random_bytes() in PHP, the secrets module in Python, SecureRandom in Java/Kotlin/Ruby, or RandomNumberGenerator in C#.',
  },

  /* ----- Network ----- */
  {
    id: 'form-http', sev: 'high', langs: ['html', 'php'], view: 'strings',
    re: /<form\b[^>]*action\s*=\s*["']http:\/\/(?!localhost|127\.0\.0\.1)/i,
    title: 'A form sends data over plain http://',
    why: 'Anyone on the same Wi-Fi (school, café) can read what is typed into the form, including passwords.',
    fix: 'Change the form action to https://.',
  },
  {
    id: 'insecure-url', sev: 'medium', langs: ['html', 'js', 'php', 'css'], view: 'strings',
    re: /(?:(?:src|href|action|data|poster)\s*=\s*["']|(?:fetch|axios(?:\.\w+)?|open|url|import|\$\.(?:get|post|ajax)|new\s+(?:WebSocket|EventSource))\s*\(\s*["'`]|url\(\s*["']?|@import\s+["'])(?:http|ws):\/\/(?!(?:localhost|127\.|0\.0\.0\.0|\[::1\]|10\.|192\.168\.|[\w-]+\.local\b|[\w.-]+\.test\b|www\.w3\.org|schemas\.|ns\.adobe\.com|purl\.org))/i,
    when: (l, m) => !/<a\b[^>]*$/i.test(l.slice(0, m.index)), // a normal link is not "loaded"
    title: 'Something is loaded over plain http://',
    why: 'Files loaded over http:// can be read or swapped by anyone between the user and the server. Browsers also block them on https sites.',
    fix: 'Change http:// to https:// (and ws:// to wss://). If the other site does not support https, host a copy of the file yourself.',
    real: 'In 2010 a tool called Firesheep let anyone on café Wi-Fi hijack Facebook and Twitter logins. Both sites switched everyone to HTTPS by 2012–2013.',
  },
  {
    id: 'insecure-url-app', sev: 'medium', langs: APP_LANGS, view: 'strings',
    re: /["'`]http:\/\/(?!(?:localhost|127\.|0\.0\.0\.0|\[::1\]|10\.|192\.168\.|[\w-]+\.local\b|www\.w3\.org|schemas\.|www\.apple\.com\/DTDs|maven\.apache\.org|ns\.adobe\.com|purl\.org|xmlpull\.org))/i,
    title: 'App talks to a server over plain http://',
    why: 'Anything sent over http:// (logins, messages, data) can be read or changed by anyone on the same Wi-Fi. iOS and Android block http by default, so this may also simply fail.',
    fix: 'Use https:// for every server address. If the server has no https, add a free certificate (e.g. Let\'s Encrypt) instead of switching the phone\'s protection off.',
  },
  {
    id: 'compromised-cdn', sev: 'high', langs: ['html', 'js', 'php'], view: 'strings',
    re: /\/\/(?:[\w-]+\.)?(?:polyfill\.io|bootcss\.com|bootcdn\.net|staticfile\.(?:org|net))\b/i,
    title: 'Script loaded from a CDN that was taken over by attackers',
    why: 'These CDN domains were bought by a new owner who used them to slip malware into the websites that loaded them.',
    fix: 'Remove the script. Modern browsers rarely need polyfills; if you do, use a copy from cdnjs.cloudflare.com or host it yourself.',
    real: 'In June 2024 the polyfill.io domain was used to inject malicious code into over 100,000 websites.',
  },
  {
    id: 'cors-star', sev: 'low', langs: ['js', 'php', 'py'], view: 'strings',
    re: /Access-Control-Allow-Origin["']?\s*[:,=]?\s*["']?\s*\*|allow_origins\s*=\s*\[\s*["']\*["']|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|origin\s*:\s*["']\*["']/i,
    title: 'CORS allows every website ("*")',
    why: 'Any website can read your API\'s answers from a visitor\'s browser. Browsers never send cookies with "*", so this is only risky if the API shows private data without a login (for example, a server inside a school network).',
    fix: 'If the API is meant to be public, this is fine. Otherwise list only the sites that need it, e.g. origin: ["https://mysite.com"].',
  },
  {
    id: 'cors-default', sev: 'low', langs: ['js'],
    re: /\bcors\(\s*\)/,
    title: 'cors() is used with no settings (allows every site)',
    why: 'With no options, the cors package lets any website call your server.',
    fix: 'Pass an allow-list: cors({ origin: "https://mysite.com" }).',
  },
  {
    id: 'tls-off', sev: 'high', langs: ['js', 'py', 'php', ...APP_LANGS, 'text'], view: 'strings',
    re: /[(,]\s*verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)|InsecureSkipVerify\s*:\s*true|ServerCertificateValidationCallback\s*\+?=.*=>\s*true|ALLOW_ALL_HOSTNAME_VERIFIER|(?:HostnameVerifier|setHostnameVerifier)\b[^;\n]*->\s*true|checkServerTrusted\s*\([^)]*\)\s*(?:throws\s+[\w.]+\s*)?\{\s*\}|danger_accept_invalid_certs\s*\(\s*true|VERIFY_NONE|\bcurl\b[^\n|]*\s(?:-k|--insecure)\b/i,
    title: 'HTTPS certificate checking is turned off',
    why: 'Your code will happily talk to a fake server, so an attacker on the network can read and change everything.',
    fix: 'Remove this setting. If a certificate error happens, fix the certificate instead of switching the check off.',
  },

  /* ----- Databases & commands ----- */
  {
    id: 'sql-concat', sev: 'high', langs: ['js', 'php', 'py', 'swift', 'kotlin', 'java', 'csharp', 'go', 'ruby', 'dart', 'c', 'objc', 'rust'], view: 'strings',
    re: /"\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*(?:\\\(|#\{)|\$"\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*\{|Sprintf\(\s*"\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*%[sv]|(["'`])\s*(?:SELECT|INSERT|UPDATE|DELETE|REPLACE)\b(?:(?!\1).)*\b(?:FROM|INTO|SET|WHERE|VALUES)\b(?:(?!\1).)*\1\s*(?:\+|\.\s*\$|%\s*[\w(])|`\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{|\bf"\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*\{|\bf'\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^']*\{|["']\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*\{\w*\}[^"']*["']\s*\.format\(|"\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*\$[A-Za-z_]\w*/i,
    when: (l, m) => {
      const rest = l.slice(m.index + m[0].length);
      if (/^\s*(["'`])(?:(?!\1).)*\1\s*(?:[;,)]|$)/.test(rest)) return false; // only glues two fixed strings
      if (/\b(?:SELECT|INSERT|UPDATE|DELETE|REPLACE)\b/.test(m[0])) return true; // SQL written in capitals
      return /\bwhere\b|\bvalues\s*\(|\bset\s+\w+\s*=|\*|\bjoin\b/i.test(m[0]); // lowercase: needs more SQL signs
    },
    title: 'SQL query is glued together with variables (SQL injection)',
    why: 'If a user types something like \' OR 1=1 -- into a form, they can change your query to read every account, or delete the whole table.',
    fix: 'Use prepared statements / parameters: db.query("SELECT * FROM users WHERE id = ?", [id]) in JS, $stmt = $pdo->prepare(...) in PHP, cursor.execute("... WHERE id = %s", (id,)) in Python, sqlite3_bind_* / GRDB arguments in Swift, PreparedStatement in Java/Kotlin, db.Query("... WHERE id = $1", id) in Go.',
    real: 'Injection is still in the OWASP Top 10 (2025). Big sites use frameworks that make prepared statements the default so nobody can forget.',
  },
  {
    id: 'cmd-exec-js', sev: 'high', langs: ['js'],
    re: /(?:(?:^|[^.\w$])|(?:child_process|childProcess|cp)\.)(?:exec|execSync)\s*\([^)]*(?:\+|\$\{|req\.|request\.)|\bspawn(?:Sync)?\s*\([^)]*shell\s*:\s*true/,
    title: 'A shell command is built from variables',
    why: 'If a user controls part of the command, they can add ; rm -rf / or anything else and run it on your server.',
    fix: 'Use execFile/spawn with an argument array (no shell), and only allow values from a fixed list.',
  },

  {
    id: 'cmd-exec-app', sev: 'high', langs: APP_LANGS, view: 'strings',
    re: /Runtime\.getRuntime\(\)\.exec\s*\([^;]*\+|ProcessBuilder\s*\([^;]*\+|exec\.Command\(\s*"(?:ba|z)?sh"\s*,\s*"-c"\s*,[^)\n]*(?:\+|Sprintf)|\bsystem\s*\(\s*"[^"]*#\{|`[^`\n]*#\{[^`\n]*`|%x\{[^}\n]*#\{|\b(?:system|popen)\s*\(\s*[A-Za-z_]\w*\s*[,)]/,
    when: (l, m, info) => info.ctx.lang !== 'shell',
    title: 'A shell command is built from variables',
    why: 'If a user controls part of the command, they can add ; rm -rf / or anything else and run it on your computer or server.',
    fix: 'Run the program directly with a list of arguments (ProcessBuilder("prog", arg), exec.Command("prog", arg), Process with arguments in Swift) instead of going through a shell, and only allow known values.',
  },
  {
    id: 'mobile-storage-secret', sev: 'medium', langs: ['swift', 'objc', 'kotlin', 'java', 'dart'], view: 'strings',
    re: /(?:UserDefaults[\w.()]*\.set\([^)]*forKey:\s*|@AppStorage\(\s*|setObject:[^\]]*forKey:\s*@?|\.put(?:String|StringSet)\(\s*|\.setString\(\s*)"[^"]*(?:token|passw|secret|api_?key|session|auth(?!or)|jwt|pin\b)/i,
    title: 'Login token or password saved in plain app settings',
    why: 'UserDefaults / @AppStorage (iPhone) and SharedPreferences (Android) are ordinary files. They end up in backups and can be read on jailbroken or rooted phones.',
    fix: 'Keep tokens and passwords in the Keychain on iPhone (or a small wrapper like KeychainAccess), the Android Keystore on Android, or flutter_secure_storage in Flutter.',
  },
  {
    id: 'webview-js-inject', sev: 'medium', langs: ['swift', 'objc', 'kotlin', 'java', 'dart'], view: 'strings',
    re: /evaluateJavaScript\(\s*"[^"]*(?:\\\(|"\s*\+)|evaluateJavascript\(\s*"[^"]*(?:\$\{?\w|"\s*\+)|loadUrl\(\s*"javascript:[^"]*(?:\$\{?\w|"\s*\+)|runJavaScript(?:ReturningResult)?\(\s*['"][^'"]*\$\{?\w/,
    title: 'Web view runs JavaScript built from a variable',
    why: 'If the variable contains a quote and some code (for example from a user name or a web address), that code runs inside the web page with access to everything it can see.',
    fix: 'Pass data as an argument instead: callAsyncJavaScript("show(x)", arguments: ["x": value]) on iOS 14+, or JSON-encode the value before putting it into the script.',
  },
  {
    id: 'c-gets', sev: 'high', langs: ['c', 'objc'],
    re: /(?:^|[^.\w])gets\s*\(/,
    title: 'gets() can overflow memory',
    why: 'gets() has no size limit, so a long line of input writes past the end of the buffer. This is a classic way to crash or take over a program, and it was removed from the C language in 2011.',
    fix: 'Use fgets(buffer, sizeof buffer, stdin) instead.',
  },
  {
    id: 'shell-pipe', sev: 'medium', langs: ['shell', 'text'], view: 'strings',
    re: /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/,
    title: 'A script from the internet is run without being checked',
    why: 'Whatever that web address sends back runs straight away with your permissions. If the site or the connection is hacked, so is your computer or server.',
    fix: 'Download the script first, read it (or check its checksum), then run it. In Dockerfiles, pin a version and verify the download.',
  },
  {
    id: 'chmod-777', sev: 'low', langs: ['shell', 'text', 'py', 'ruby', 'php'], view: 'strings',
    re: /chmod\s+(?:-R\s+)?0?777\b|chmod\s*\([^)]*0o?777/,
    title: 'Files are made writable by everyone (chmod 777)',
    why: 'Any user or program on the machine can then change these files, for example to slip in their own code.',
    fix: 'Use the smallest permissions that work, e.g. 755 for folders and 644 for files (600 for secrets).',
  },
  {
    id: 'ruby-html-safe', sev: 'medium', langs: ['ruby', 'html'], view: 'raw',
    re: /\.html_safe\b|<%==|\braw\s*\(?\s*@/,
    title: 'Rails escaping is switched off (html_safe / raw)',
    why: 'Rails normally escapes text so <script> can\'t run. html_safe and raw turn that off, so user text can run as code (XSS).',
    fix: 'Remove html_safe / raw, or clean the HTML first with sanitize(value).',
  },

  /* ----- PHP ----- */
  {
    id: 'php-echo-input', sev: 'high', langs: ['php', 'html'], view: 'strings',
    re: /\b(?:echo|print|printf)\b[^;]*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)|<\?=\s*\$_(?:GET|POST|REQUEST|COOKIE)/,
    when: (l) => !/htmlspecialchars|htmlentities|intval|\(int\)|filter_var|json_encode/.test(l),
    title: 'User input is printed onto the page without escaping (PHP)',
    why: 'Someone can put <script> in the URL or form and it runs for every visitor who opens that link (XSS).',
    fix: 'Wrap it: echo htmlspecialchars($_GET["name"], ENT_QUOTES, "UTF-8");',
  },
  {
    id: 'php-sql-input', sev: 'critical', langs: ['php'], view: 'strings',
    re: /(?:mysqli?_query|->query|->exec|pg_query)\s*\([^;]*\$_(?:GET|POST|REQUEST|COOKIE)/,
    title: 'Form or URL data goes straight into a database query (PHP)',
    why: 'This is a textbook SQL injection: attackers can read, change or delete your whole database.',
    fix: 'Use PDO prepared statements: $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?"); $stmt->execute([$_GET["id"]]);',
  },
  {
    id: 'php-include-input', sev: 'critical', langs: ['php'], view: 'strings',
    re: /\b(?:include|require)(?:_once)?\s*\(?\s*[^;]*\$_(?:GET|POST|REQUEST|COOKIE)/,
    title: 'A file is included based on user input (PHP)',
    why: 'Attackers can make your server load any file, like /etc/passwd or a script they uploaded.',
    fix: 'Map allowed values to fixed file names: $pages = ["home" => "home.php"]; include $pages[$page] ?? "404.php";',
  },
  {
    id: 'php-exec', sev: 'high', langs: ['php'], view: 'strings',
    re: /(?:^|[^>:\w$])(?:exec|system|shell_exec|passthru|popen|proc_open)\s*\([^)]*\$/,
    when: (l) => !/escapeshellarg/.test(l),
    title: 'A shell command uses a variable (PHP)',
    why: 'If the variable comes from a user, they can run any command on your server.',
    fix: 'Avoid shell commands. If you must, wrap every value in escapeshellarg() and only allow known values.',
  },
  {
    id: 'php-unserialize', sev: 'high', langs: ['php'], view: 'strings',
    re: /\bunserialize\s*\(\s*\$_/,
    title: 'unserialize() is run on user input (PHP)',
    why: 'Crafted input can create objects that run code on your server.',
    fix: 'Use json_decode() for data coming from users.',
  },
  {
    id: 'php-errors', sev: 'low', langs: ['php'], view: 'strings',
    re: /ini_set\s*\(\s*["']display_errors["']\s*,\s*["']?(?:1|on|true)\b/i,
    title: 'PHP errors are shown to visitors',
    why: 'Error messages reveal file paths, database names and code details that help attackers.',
    fix: 'Turn display_errors off on the live site and write errors to a log file instead (error_reporting(E_ALL) itself is fine).',
  },

  /* ----- Python ----- */
  {
    id: 'py-exec', sev: 'high', langs: ['py'],
    re: /(?:^|[^.\w])exec\s*\(/,
    title: 'exec() runs text as Python code',
    why: 'Whoever controls that text can run anything on your server.',
    fix: 'Remove exec(). Use a dictionary of allowed functions or json.loads for data.',
  },
  {
    id: 'py-shell', sev: 'high', langs: ['py'],
    re: /shell\s*=\s*True|\bos\.(?:system|popen)\s*\(/,
    // A fixed command like os.system("clear") is harmless: only flag commands built from variables.
    when: (l) => !(/\(\s*[rbu]?(["'])\s*\1\s*[,)]/i.test(l) && !/\+|%|\.format|\bf["']/.test(l)),
    title: 'A command runs through the system shell (Python)',
    why: 'If any part of the command comes from a user, they can add extra commands.',
    fix: 'Use subprocess.run(["program", arg1, arg2]) with a list and shell=False.',
  },
  {
    id: 'py-deserialize', sev: 'high', langs: ['py'],
    re: /\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)|\bmarshal\.loads?\s*\(/,
    title: 'Unsafe loading of data (pickle / yaml.load)',
    why: 'pickle and yaml.load can run code hidden in the data. A malicious file = full server takeover.',
    fix: 'Use json, or yaml.safe_load(). Only unpickle files you created yourself.',
  },
  {
    id: 'py-debug', sev: 'medium', langs: ['py'],
    re: /(?:\.run\s*\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True)/,
    title: 'Debug mode is switched on (Python / Flask / Django)',
    why: 'Flask\'s debugger opens a Python console on error pages, protected only by a PIN that attackers can sometimes work out. Django debug pages leak settings and code.',
    fix: 'Set debug=False / DEBUG = False for the live site, and read it from an environment variable.',
  },

  /* ----- Weak crypto ----- */
  {
    id: 'weak-hash', sev: 'low', langs: ['js', 'php', 'py', ...APP_LANGS.filter((x) => x !== 'shell')], view: 'strings',
    re: /\b(?:md5|sha1)\s*\(|createHash\s*\(\s*["'](?:md5|sha1)["']|hashlib\.(?:md5|sha1)\s*\(|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"|\bCC_(?:MD5|SHA1)\s*\(|Insecure\.(?:MD5|SHA1)\b|\b(?:md5|sha1)\.(?:New|Sum)\(|Digest::(?:MD5|SHA1)\b|\b(?:MD5|SHA1)\.Create\(/i,
    when: (l, m, info) => !/usedforsecurity\s*=\s*False/.test(l) && !nearby(info, /pwned|hibp/i, 6),
    title: 'Weak hash (MD5 / SHA-1) is used',
    why: 'MD5 and SHA-1 are broken. Passwords hashed with them can be cracked in seconds.',
    fix: 'For passwords use bcrypt or argon2 (password_hash() in PHP). For other checks use SHA-256.',
    real: 'LinkedIn stored passwords as unsalted SHA-1 in 2012. Around 117 million of them were later cracked and sold.',
  },

  /* ----- HTML / JS links ----- */
  {
    id: 'inline-handler', sev: 'low', langs: ['html'], view: 'strings',
    re: /<[a-z][^>]*\son(?:click|load|error|mouseover|mouseout|submit|change|input|focus|blur|keyup|keydown|keypress)\s*=/i,
    title: 'Inline event handler (onclick="…") in the HTML',
    why: 'Inline JavaScript stops you from using a strong Content-Security-Policy, which is one of the best defences against XSS.',
    fix: 'Give the element an id and attach the handler in your .js file with addEventListener("click", …).',
  },
  {
    id: 'window-open-opener', sev: 'low', langs: WEB, view: 'strings',
    re: /\bwindow\.open\s*\([^)]*["']_blank["']\s*\)/,
    when: (l) => !/noopener|noreferrer/.test(l),
    title: 'window.open() gives the new tab control of yours',
    why: 'Unlike normal links, a window opened with window.open() can still change your page through window.opener and swap it for a fake login page (tab-nabbing).',
    fix: 'Add "noopener" as the third argument: window.open(url, "_blank", "noopener").',
  },

  /* ----- CSS ----- */
  {
    id: 'css-expression', sev: 'low', langs: ['css'], view: 'strings',
    re: /expression\s*\(|behavior\s*:\s*url|-moz-binding/i,
    title: 'Old CSS feature that can run code',
    why: 'expression(), behavior: and -moz-binding let CSS run scripts in old browsers.',
    fix: 'Remove them. Do the same thing with normal CSS or JavaScript.',
  },
  {
    id: 'css-remote-import', sev: 'info', langs: ['css'], view: 'strings',
    re: /@import\s+(?:url\()?\s*["']?https:\/\/(?!fonts\.googleapis\.com)/i,
    title: 'CSS loads a stylesheet from another website',
    why: 'Outside CSS can change how your page looks (e.g. hide or fake buttons) and can track visitors.',
    fix: 'Download the stylesheet and host it alongside your own files.',
  },

  /* ----- Lessons from social media breaches ----- */
  {
    id: 'secret-in-log', sev: 'high', langs: ['js', 'html', 'php', 'py', ...APP_LANGS], view: 'strings',
    re: /(?:console\.(?:log|info|debug|warn|error)|\bprint(?:ln)?|\bdebugPrint|\bNSLog|\bos_log|\bLog\.[dviwe]|System\.(?:out|err)\.print(?:ln|f)?|fmt\.(?:Print|Fprint)\w*|\blog\.(?:Print|Fatal)\w*|Console\.Write(?:Line)?|e?println!|\blogger\.\w+|\blogging\.\w+|\berror_log|\bvar_dump|\bprint_r)\s*\(.*(?:passw|\bpwd\b|\bpw\b|token|secret|api_?key|credit|card_?number|\bssn\b)|(?:^|[;{]\s*)(?:puts|echo)\s.*(?:passw|\bpwd\b|\bpw\b|token|secret|api_?key|credit|card_?number|\bssn\b)/i,
    // The secret must be a variable that is printed, not just a word inside the message.
    when: (l, m, info) => {
      const kw = /passw|\bpwd\b|\bpw\b|token|secret|api_?key|credit|card_?number|\bssn\b/i;
      // …or a variable placed inside the text: f"{password}" (Python), "\(token)" (Swift), "#{token}" (Ruby), "$token" / "${token}" (Kotlin, shell).
      return kw.test(info.co.slice(m.index)) || new RegExp('(?:\\{|\\\\\\(|#\\{|\\$\\{?)[^})"\']*(?:' + kw.source + ')', 'i').test(l.slice(m.index));
    },
    title: 'Password or secret is written to a log',
    why: 'Logs get copied, backed up and read by lots of people. A password in a log is a password stored in plain text.',
    fix: 'Never log passwords, tokens or card numbers. Log the event ("login failed for user 42") without the secret.',
    real: 'Twitter (2018) asked all 300M+ users to change passwords after a bug wrote them to an internal log. Facebook (2019) had passwords in logs going back to 2012 and was fined €91M.',
  },
  {
    id: 'password-fast-hash', sev: 'high', langs: ['js', 'php', 'py'], view: 'strings',
    re: /(?:\b(?:md5|sha1|sha256|sha512)\s*\(|createHash\s*\(\s*["'](?:md5|sha1|sha256|sha512)["']|hashlib\.(?:md5|sha1|sha256|sha512)\s*\(|\bhash\s*\(\s*["'](?:md5|sha1|sha256|sha512)["']).*(?:passw|\bpwd\b|\bpw\b)|(?:passw|\bpwd\b).*(?:\b(?:md5|sha1|sha256|sha512)\s*\(|createHash\s*\(\s*["'](?:md5|sha1|sha256|sha512)["']|hashlib\.(?:md5|sha1|sha256|sha512))/i,
    // Hashing a reset token with SHA-256, or a password for the Have I Been Pwned check, is correct.
    when: (l, m, info) => !/bcrypt|argon2|scrypt|pbkdf2|password_hash|reset|token/i.test(l) && !nearby(info, /pwned|hibp/i, 6),
    title: 'Passwords are hashed with a fast hash (MD5/SHA)',
    why: 'MD5 and SHA hashes are built to be fast, so a graphics card can try billions of guesses per second and crack most passwords.',
    fix: 'Use a slow password hash: Argon2id (best), scrypt or bcrypt. PHP: password_hash(). Node: the argon2 or bcrypt package. Python: argon2-cffi or bcrypt.',
    real: 'LinkedIn (2012) used unsalted SHA-1. About 117 million passwords were cracked and sold in 2016.',
  },
  {
    id: 'plaintext-password-compare', sev: 'high', langs: ['js', 'php', 'py'], view: 'strings',
    re: /(?:\.(?:password|passwd|pwd)\b|\[["'](?:password|passwd|pwd)["']\])\s*(?:===?|!==?)\s*(?:req\.|request\.|\$_POST|body\.|input|form|data\.|password\b|pw\b)|(?:req\.body|request\.(?:form|json)|\$_POST)[.[]["']?(?:password|pw|pwd)["']?\]?\s*(?:===?|!==?)/i,
    // "password === confirmPassword" on a sign-up form is a normal check, not a stored password.
    when: (l) => !/confirm|repeat|again|retype|password_?2|verify|undefined|null|""|''|\.length|typeof/i.test(l),
    title: 'Passwords are compared as plain text (so they are stored unhashed)',
    why: 'If you can compare the typed password directly with the saved one, the saved one is not hashed. One database leak exposes every password.',
    fix: 'Store only a hash: argon2.hash(pw) / password_hash($pw). To log in, use argon2.verify() / bcrypt.compare() / password_verify().',
    real: 'Facebook was fined €91M (2024) for keeping passwords in plain text inside its own systems.',
  },
  {
    id: 'account-enumeration', sev: 'medium', langs: ['js', 'php', 'py'], view: 'strings',
    re: /["'`][^"'`]*(?:user(?:name)? (?:does not|doesn't|doesnt) exist|user not found|no (?:user|account) (?:found|with)|email (?:is )?not (?:registered|found)|account (?:does not|doesn't) exist|(?:wrong|incorrect) password|email (?:is )?already (?:registered|taken|in use))[^"'`]*["'`]/i,
    // Only when the text is actually sent back to someone (not quiz text or a test).
    when: (l, m, info) => /send|json|render|alert|throw|error|message|msg|status|flash|echo|print|raise|return|text|html|toast|notify|abort|die|reply|respond|feedback|warning/i.test(info.co),
    title: 'Error message reveals whether an account exists',
    why: 'Different messages for "no such user" and "wrong password" let attackers test millions of emails or phone numbers and build a list of who uses your site.',
    fix: 'Use one message for every failure, like "Email or password is incorrect". For sign-up and password reset, say "If that email is valid, we sent you a link."',
    real: 'Twitter (2022): a feature that told you which account owned an email or phone number was abused to collect 5.4 million accounts. Facebook (2021): its contact importer was abused to scrape 533M phone numbers, and Meta was fined €265M.',
  },
  {
    id: 'cookie-flags-off', sev: 'medium', langs: ['js', 'py', 'php'], view: 'strings',
    re: /httpOnly\s*:\s*false|secure\s*:\s*false|sameSite\s*:\s*["']?none|SESSION_COOKIE_(?:SECURE|HTTPONLY)\s*=\s*False|(?:CSRF|SESSION)_COOKIE_SECURE\s*=\s*False|session\.cookie_(?:httponly|secure)["']?\s*,\s*["']?(?:0|false|off)/i,
    // "secure: false" is also an email (SMTP) setting, so only flag it near cookie code.
    when: (l, m, info) => /SESSION_|session\.cookie/.test(m[0]) || nearby(info, /cookie|session/i, 4),
    title: 'Login cookie protections are switched off',
    why: 'Without HttpOnly, an XSS bug can read the session cookie. Without Secure, it can travel over plain http. SameSite=None makes CSRF attacks easier.',
    fix: 'Set session cookies with httpOnly: true, secure: true and sameSite: "lax" (or "strict").',
    real: 'Chrome made SameSite=Lax the default for all cookies in 2020 because cross-site request forgery was so common.',
  },
  {
    id: 'short-password-min', sev: 'medium', langs: ['js', 'html', 'php', 'py'], view: 'strings',
    re: /(?:passw\w*|\bpw\b|\bpwd\b)[\w.[\]"']*\.?(?:length|len\(\w*\)|strlen\(\$\w+\))\s*<\s*[2-7]\b|minlength\s*=\s*["']?[2-7]["'\s>]|len\(\s*passw\w*\s*\)\s*<\s*[2-7]\b|strlen\(\s*\$passw\w*\s*\)\s*<\s*[2-7]\b/i,
    when: (l) => !/minlength/i.test(l) || /password/i.test(l),
    title: 'Minimum password length is too short',
    why: 'Short passwords can be guessed quickly. The US standard (NIST SP 800-63B, 2025) says at least 15 characters if the password is the only login factor, or at least 8 with two-step login.',
    fix: 'Require at least 8 characters (15 if you have no two-step login), allow up to 64+, and check new passwords against a list of leaked ones (e.g. Have I Been Pwned). Skip "must have a symbol" rules: NIST says not to use them.',
  },
  {
    id: 'weak-csp', sev: 'low', langs: ['html', 'js', 'php', 'py'], view: 'strings',
    re: /Content-Security-Policy/i,
    when: (l) => cspIsWeak(l),
    title: "Content-Security-Policy lets inline or eval'd scripts run",
    why: "'unsafe-eval' in any policy, or 'unsafe-inline' for scripts without a nonce or hash, switches off most of the protection a CSP gives you against XSS. ('unsafe-inline' for styles only is much less risky.)",
    fix: "Move inline scripts into .js files, then remove 'unsafe-inline' and 'unsafe-eval' from script-src. The strongest setup is a nonce + 'strict-dynamic' policy.",
    real: "A 2016 Google study found 94.7% of website CSPs could be bypassed. YouTube now uses a strict nonce-based CSP with Trusted Types.",
  },

  /* ----- Leftovers ----- */
  {
    id: 'debugger', sev: 'info', langs: WEB,
    re: /(?:^|[;{}\s])debugger\s*;?\s*$/,
    title: 'debugger statement left in the code',
    why: 'It pauses the page for anyone with dev tools open and shows you forgot to clean up.',
    fix: 'Delete the debugger; line before publishing.',
  },
];

/* ---------------------------------------------------------------------
   6. Rules that need to look at the whole file
   --------------------------------------------------------------------- */
function lineOf(text, index) {
  let n = 1;
  for (let i = 0; i < index; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
}

/** Whole HTML tags (even ones split over several lines) with their attributes. */
function tagsOf(ctx, names) {
  const out = [];
  const re = new RegExp(`<(${names})\\b((?:[^>"']|"[^"]*"|'[^']*')*)>`, 'gi');
  let m;
  while ((m = re.exec(ctx.ncText))) out.push({ name: m[1].toLowerCase(), attrs: m[2], line: lineOf(ctx.text, m.index) });
  return out;
}
function attr(attrs, name) {
  const m = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(attrs);
  return m ? (m[1] ?? m[2] ?? m[3]) : null;
}

/** Scripts that change on purpose: an integrity hash would make them stop loading. */
const SRI_SKIP = /^(?:https?:)?\/\/(?:fonts\.googleapis\.com|fonts\.gstatic\.com|js\.stripe\.com|m\.stripe\.network|www\.googletagmanager\.com|(?:ssl|www)\.google-analytics\.com|www\.google\.com\/recaptcha|www\.gstatic\.com\/recaptcha|www\.recaptcha\.net|challenges\.cloudflare\.com|(?:js\.)?hcaptcha\.com|maps\.googleapis\.com|apis\.google\.com|accounts\.google\.com|connect\.facebook\.net|platform\.twitter\.com|www\.youtube\.com|static\.cloudflareinsights\.com|kit\.fontawesome\.com|use\.typekit\.net|www\.paypal\.com|js\.braintreegateway\.com)/i;
/** Well-known video / map / music embeds that break or are low risk when sandboxed. */
const EMBED_OK = /^(?:https?:)?\/\/(?:www\.)?(?:youtube\.com\/embed|youtube-nocookie\.com|player\.vimeo\.com|google\.com\/maps|maps\.google\.|open\.spotify\.com\/embed|w\.soundcloud\.com|codepen\.io|docs\.google\.com|embed\.music\.apple\.com)/i;

const URL_SOURCE = /location\.(?:hash|search|href)|URLSearchParams|searchParams\.get|document\.(?:URL|documentURI|referrer)|window\.name/;

const FILE_RULES = [
  {
    id: 'source-to-sink-var', sev: 'critical', langs: WEB,
    title: 'Text from the web address ends up in the page',
    why: 'A value read from the web address is later put into innerHTML / eval / document.write. An attacker can send someone a link that runs their code on your site.',
    fix: 'Use element.textContent = value instead, or check the value against a list of allowed values first.',
    real: 'In 2020 Check Point found an XSS bug on TikTok\'s website that could have been used to take over accounts.',
    check(ctx) {
      const names = new Set();
      const src = /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]*)/g;
      let m;
      while ((m = src.exec(ctx.coText))) if (URL_SOURCE.test(m[2])) names.add(m[1]);
      if (!names.size) return [];
      const nameRe = new RegExp('(?:^|[^.\\w$])(?:' + [...names].map(escapeRe).join('|') + ')\\b');
      const out = [];
      ctx.co.forEach((l, i) => {
        const sink = /(?:\.(?:innerHTML|outerHTML)\s*\+?=(?!=)|document\.write(?:ln)?\s*\(|insertAdjacentHTML\s*\(|(?:^|[^.\w$])eval\s*\()(.*)/.exec(l);
        if (sink && nameRe.test(sink[1]) && !SANITIZED.test(l)) out.push({ line: i + 1 });
      });
      return out;
    },
  },
  {
    id: 'postmessage-origin', sev: 'medium', langs: ['js', 'html'],
    title: 'Messages from other windows are trusted without checking who sent them',
    why: 'Any website can postMessage to your page. If you don\'t check event.origin, an attacker\'s page can send fake commands.',
    fix: 'At the top of the handler add: if (event.origin !== "https://the-site-you-expect.com") return;',
    check(ctx) {
      const m = /addEventListener\s*\(\s*["'`]message["'`]|\bonmessage\s*=/.exec(ctx.ncText);
      if (!m || /\.origin\b/.test(ctx.ncText)) return [];
      return [{ line: lineOf(ctx.text, m.index) }];
    },
  },
  {
    id: 'password-get-form', sev: 'high', langs: ['html', 'php'],
    title: 'Password form sends data in the web address (GET)',
    why: 'Forms without method="post" put the password in the URL, where it is saved in browser history, server logs and shared links. This also happens if your JavaScript fails to load.',
    fix: 'Add method="post" to the <form> tag (and make sure the action uses https://).',
    check(ctx) {
      const out = [];
      const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
      let m;
      while ((m = formRe.exec(ctx.ncText))) {
        if (/type\s*=\s*["']?password/i.test(m[2]) && !/method\s*=\s*["']?post/i.test(m[1])) out.push({ line: lineOf(ctx.text, m.index) });
      }
      return out;
    },
  },
  {
    id: 'no-csp', sev: 'info', langs: ['html'],
    title: 'No Content-Security-Policy',
    why: 'A CSP tells the browser which scripts are allowed to run. Even if an XSS bug slips in, a good CSP can stop it.',
    fix: 'Start with a policy that won\'t break your page: <meta http-equiv="Content-Security-Policy" content="object-src \'none\'; base-uri \'self\'">. Stricter rules like script-src \'self\' block inline scripts and outside libraries, so test them first (for example with a Content-Security-Policy-Report-Only server header).',
    check(ctx) {
      const m = /<head\b/i.exec(ctx.ncText);
      if (!m || /Content-Security-Policy/i.test(ctx.ncText)) return [];
      return [{ line: lineOf(ctx.text, m.index) }];
    },
  },
  {
    id: 'no-sri', sev: 'low', langs: ['html', 'php'],
    title: 'Outside script or stylesheet loaded without an integrity check',
    why: 'If that other site (a CDN) is ever hacked, the attacker\'s code runs on your website too.',
    fix: 'For files with a fixed version number in the URL (e.g. …/jquery@3.7.1/…), add integrity="sha384-…" crossorigin="anonymous" (the CDN gives you this), or download the file and host it yourself.',
    real: 'Supply-chain attacks are #3 in the OWASP Top 10 (2025). Google created the SLSA framework in 2021 to protect the code it pulls in.',
    check(ctx) {
      const out = [];
      for (const t of tagsOf(ctx, 'script|link')) {
        const url = attr(t.attrs, t.name === 'script' ? 'src' : 'href');
        if (!url || !/^(?:https?:)?\/\//i.test(url) || /\/\/(?:localhost|127\.)/.test(url) || SRI_SKIP.test(url)) continue;
        if (t.name === 'link' && !/stylesheet|preload|modulepreload/i.test(attr(t.attrs, 'rel') || '')) continue;
        if (attr(t.attrs, 'integrity') === null) out.push({ line: t.line });
      }
      return out;
    },
  },
  {
    id: 'iframe-sandbox', sev: 'low', langs: ['html', 'php'],
    title: 'iframe without the sandbox attribute',
    why: 'The embedded page gets full power: it can run scripts, open popups and redirect your page.',
    fix: 'Add sandbox with only the permissions it really needs, e.g. sandbox="allow-scripts", then check that the embed still works.',
    check(ctx) {
      return tagsOf(ctx, 'iframe')
        .filter((t) => attr(t.attrs, 'sandbox') === null && !EMBED_OK.test(attr(t.attrs, 'src') || ''))
        .map((t) => ({ line: t.line }));
    },
  },
  {
    id: 'autocomplete-pw', sev: 'info', langs: ['html', 'php'],
    title: 'Password box has no autocomplete setting',
    why: 'Telling the browser what the field is ("current-password" or "new-password") makes password managers work properly, which helps people use strong passwords.',
    fix: 'Add autocomplete="current-password" (log-in) or autocomplete="new-password" (sign-up).',
    check(ctx) {
      return tagsOf(ctx, 'input')
        .filter((t) => /^password$/i.test(attr(t.attrs, 'type') || '') && attr(t.attrs, 'autocomplete') === null)
        .map((t) => ({ line: t.line }));
    },
  },
  {
    id: 'blank-target', sev: 'info', langs: ['html', 'php'],
    title: 'Link opens a new tab without rel="noopener"',
    why: 'Modern browsers already protect target="_blank" links, but very old browsers let the new page swap your tab for a fake login page (tab-nabbing).',
    fix: 'Add rel="noopener noreferrer" to links that use target="_blank".',
    check(ctx) {
      return tagsOf(ctx, 'a|area|form')
        .filter((t) => /^_blank$/i.test(attr(t.attrs, 'target') || '') && !/noopener|noreferrer/i.test(attr(t.attrs, 'rel') || ''))
        .map((t) => ({ line: t.line }));
    },
  },
  {
    id: 'cors-reflect', sev: 'high', langs: ['js'],
    title: 'CORS lets any website make logged-in requests',
    why: 'The server copies whatever website asks into Access-Control-Allow-Origin and also allows cookies. Any site a user visits can then read their private data from your API.',
    fix: 'Check the Origin against a fixed list of your own sites before allowing it, e.g. cors({ origin: ["https://mysite.com"], credentials: true }).',
    check(ctx) {
      const m = /Access-Control-Allow-Origin["']?\s*,\s*req(?:uest)?\.headers?(?:\.origin|\[["']origin["']\])|\borigin\s*:\s*true\b/.exec(ctx.ncText);
      if (!m || !/credentials\s*:\s*true|Allow-Credentials["']?\s*,\s*["']?true/i.test(ctx.ncText)) return [];
      return [{ line: lineOf(ctx.text, m.index) }];
    },
  },
  {
    id: 'html-comment-leak', sev: 'low', langs: ['html', 'php'], secret: true,
    title: 'HTML comment reveals sensitive notes',
    why: 'Everyone can read HTML comments with "View Source". Notes about passwords, admin pages or bugs give attackers a map.',
    fix: 'Delete the comment, or move the note into your server code or a private document.',
    check(ctx) {
      const out = [];
      const re = /<!--([\s\S]*?)-->/g;
      let m;
      while ((m = re.exec(ctx.text))) {
        const c = m[1];
        const sensitive = /\b(?:passw\w*|secret|api ?key|token|credential|backdoor|staging|db_\w+|database|admin (?:panel|page|url|login|password))\b/i.test(c);
        const note = /\b(?:todo|fixme|hack|xxx|bug)\b/i.test(c) && /\b(?:remove|before launch|before release|security|auth|login|admin|password|key)\b/i.test(c);
        if (sensitive || note) out.push({ line: lineOf(ctx.text, m.index) });
      }
      return out;
    },
  },
  {
    id: 'console-log', sev: 'info', langs: ['js', 'html'],
    title: 'console.log left in browser code',
    why: 'Logs are visible to anyone who opens dev tools. They often leak user data, tokens or how your code works.',
    fix: 'Remove console.log calls before publishing, especially ones that print user data or server responses.',
    check(ctx) {
      // Server code (Node.js) logs to the server's terminal, which visitors can't see.
      if (ctx.lang === 'js' && /\brequire\s*\(|from\s+["']node:|\bprocess\.(?:argv|exit|on|stdout)\b|\.listen\s*\(|module\.exports/.test(ctx.coText)) return [];
      const lines = [];
      ctx.co.forEach((l, i) => { if (/\bconsole\.(?:log|debug|dir|table)\s*\(/.test(l)) lines.push(i + 1); });
      if (!lines.length) return [];
      return [{ line: lines[0], note: lines.length > 1 ? `Found ${lines.length} times (lines ${lines.slice(0, 8).join(', ')}${lines.length > 8 ? ', …' : ''}).` : '' }];
    },
  },
  {
    id: 'no-rate-limit', sev: 'medium', langs: ['js', 'py'],
    title: 'Login / sign-up has no rate limiting',
    why: 'Without a limit, bots can try thousands of passwords per minute (credential stuffing) or mass-create fake accounts.',
    fix: 'Limit attempts per IP and per account, e.g. express-rate-limit (Node) or Flask-Limiter (Python): around 5–10 login tries per minute, then slow down or show a CAPTCHA.',
    real: 'Snapchat (2014): its "Find Friends" feature had no rate limit, and 4.6M usernames and phone numbers were scraped. Researchers had warned them months earlier.',
    check(ctx) {
      // Only server routes (app.post / router.post / @app.route), not a browser calling axios.post("/login").
      const m = /\b(?:app|router|server|api|fastify|route|r)\.(?:post|all|route|put)\s*\(\s*["'`][^"'`]*(?:login|signin|sign-in|signup|sign-up|register|auth|reset|forgot|otp|verify)[^"'`]*["'`]|@\w+\.(?:route|post)\s*\(\s*["'][^"']*(?:login|signin|signup|register|auth|reset|forgot)/i.exec(ctx.ncText);
      if (!m || /rate.?limit|limiter|throttl|slowDown|brute|turnstile|captcha/i.test(ctx.ncText)) return [];
      return [{ line: lineOf(ctx.text, m.index) }];
    },
  },
  {
    id: 'no-security-headers', sev: 'low', langs: ['js'],
    title: 'Express server sends no security headers',
    why: 'Headers like Strict-Transport-Security, Content-Security-Policy and X-Frame-Options tell the browser to block whole types of attacks. Express sends none by default.',
    fix: 'Install helmet and add app.use(helmet()) near the top of your server file.',
    real: 'Facebook and Discord send X-Frame-Options: DENY so nobody can hide their site in an invisible frame (clickjacking). Facebook, YouTube, Twitter, Discord and Reddit are on the browser HSTS preload list.',
    check(ctx) {
      const m = /require\(\s*["']express["']\s*\)|from\s+["']express["']/.exec(ctx.ncText);
      if (!m || /helmet|Strict-Transport-Security|Content-Security-Policy/i.test(ctx.ncText)) return [];
      if (!/\.listen\s*\(|express\(\)/.test(ctx.ncText)) return [];
      return [{ line: lineOf(ctx.text, m.index) }];
    },
  },
  {
    id: 'signup-no-captcha', sev: 'info', langs: ['html', 'php'],
    title: 'Sign-up form has no bot check',
    why: 'Bots create fake accounts for spam and scams. Meta says around 3–5% of its monthly users are fake even after blocking millions every day.',
    fix: 'Add a free bot check such as Cloudflare Turnstile or hCaptcha, and always verify the answer on the server.',
    check(ctx) {
      const out = [];
      const re = /<form\b[^>]*>([\s\S]*?)<\/form>/gi;
      let m;
      while ((m = re.exec(ctx.text))) {
        const body = m[0];
        if (/current-password/i.test(body) || /captcha|turnstile/i.test(body)) continue;
        const pwFields = (body.match(/type\s*=\s*["']?password/gi) || []).length;
        const signup = pwFields >= 2 || /new-password/i.test(body) ||
          /<button\b[^>]*>[^<]*(?:sign\s*up|register|create (?:an )?account|join)/i.test(body) ||
          /type\s*=\s*["']?submit[^>]*value\s*=\s*["'][^"']*(?:sign\s*up|register|create)/i.test(body);
        if (pwFields && signup) out.push({ line: lineOf(ctx.text, m.index) });
      }
      return out;
    },
  },
  {
    id: 'ats-disabled', sev: 'medium', langs: ['xml'],
    title: 'iPhone app allows plain http:// everywhere (App Transport Security is off)',
    why: 'NSAllowsArbitraryLoads switches off the iOS rule that forces HTTPS, so the app can send logins and data unencrypted. Apple asks you to justify this during App Review.',
    fix: 'Remove NSAllowsArbitraryLoads and use https:// everywhere. If one old server really needs http, add an exception for just that domain (NSExceptionDomains).',
    check(ctx) {
      const m = /<key>\s*NSAllowsArbitraryLoads\s*<\/key>\s*<true\s*\/>/.exec(ctx.text);
      return m ? [{ line: lineOf(ctx.text, m.index) }] : [];
    },
  },
  {
    id: 'android-cleartext', sev: 'medium', langs: ['xml'],
    title: 'Android app allows plain http:// (usesCleartextTraffic)',
    why: 'Since Android 9 apps must use HTTPS by default. This setting switches that off, so data can be read on public Wi-Fi.',
    fix: 'Remove android:usesCleartextTraffic="true" and use https://. For a local test server, allow only that domain in a network_security_config.xml.',
    check(ctx) {
      const m = /android:usesCleartextTraffic\s*=\s*"true"|<base-config\s+cleartextTrafficPermitted\s*=\s*"true"/.exec(ctx.text);
      return m ? [{ line: lineOf(ctx.text, m.index) }] : [];
    },
  },
  {
    id: 'android-debuggable', sev: 'high', langs: ['xml'],
    title: 'Android app is marked debuggable',
    why: 'Anyone with the phone can attach a debugger to a debuggable app and read its memory, files and secrets. Google Play also refuses debuggable uploads.',
    fix: 'Delete android:debuggable from AndroidManifest.xml: Android Studio sets it automatically for debug builds only.',
    check(ctx) {
      const m = /android:debuggable\s*=\s*"true"/.exec(ctx.text);
      return m ? [{ line: lineOf(ctx.text, m.index) }] : [];
    },
  },
  {
    id: 'app-config-secret', sev: 'high', langs: ['xml'], secret: true,
    title: 'Secret stored in an app settings file (Info.plist / strings.xml)',
    why: 'Everything in Info.plist, strings.xml or other bundled files ships inside the app. Anyone can download the app, unzip it and read the value.',
    fix: 'Keep real secrets on your own server and have the app ask the server to do the work. Then change (rotate) this secret, because it is already public.',
    check(ctx) {
      const out = [];
      const re = /<key>([^<]*)<\/key>\s*<string>([^<]{6,})<\/string>|<string\s+name\s*=\s*"([^"]*)"[^>]*>([^<]{6,})<\/string>/g;
      let m;
      while ((m = re.exec(ctx.text))) {
        const key = m[1] || m[3], val = (m[2] || m[4]).trim();
        if (!/api[_-]?key|apikey|secret|token|passw|private[_-]?key|access[_-]?key/i.test(key) || /^AIza/.test(val) || /^\$\(/.test(val)) continue;
        if (looksLikeSecret(key, val)) out.push({ line: lineOf(ctx.text, m.index) });
      }
      return out;
    },
  },
  {
    id: 'package-json', sev: 'info', langs: ['json'],
    title: 'Check your npm packages for known holes',
    why: 'Most real-world hacks use old packages with known bugs. SafeScan can\'t look up versions offline.',
    fix: 'In a terminal in this folder run: npm audit — then npm audit fix to update the risky packages.',
    check(ctx) {
      if (!/(^|\/)package\.json$/i.test(ctx.name)) return [];
      return /"(?:dev)?[dD]ependencies"\s*:\s*\{\s*"/.test(ctx.text) ? [{ line: 1 }] : [];
    },
  },
];

/* ---------------------------------------------------------------------
   7. Rules that look at the whole project (all files together)
   --------------------------------------------------------------------- */
const ENV_NAME = /(^|\/)\.env(\.(?!example$|sample$|template$|dist$)[^/]*)?$/i;
const PUBLIC_DIR = /(^|\/)(?:public|static|dist|build|www|htdocs|public_html|out|docs)\//i;

function envHasValues(text) {
  return text.split(/\r?\n/).some((l) => /^\s*(?:export\s+)?[A-Za-z0-9_]+\s*=\s*(?!["']{2}\s*$)\S+/.test(l) && !/^\s*#/.test(l));
}

/** A small .gitignore reader: returns a function that says if a path is ignored. */
function gitignoreMatcher(text) {
  const rules = [];
  for (let line of text.split(/\r?\n/)) {
    line = line.replace(/\s+$/, '');
    if (!line || line.startsWith('#')) continue;
    let neg = false;
    if (line.startsWith('!')) { neg = true; line = line.slice(1); }
    let dirOnly = false;
    if (line.endsWith('/')) { dirOnly = true; line = line.slice(0, -1); }
    const anchored = line.includes('/');
    line = line.replace(/^\//, '');
    let re = '';
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (c === '*') {
        if (line[i + 1] === '*') { re += '.*'; i++; if (line[i + 1] === '/') i++; } else re += '[^/]*';
      } else if (c === '?') re += '[^/]';
      else re += escapeRe(c);
    }
    rules.push({ neg, re: new RegExp((anchored ? '^' : '(?:^|/)') + re + (dirOnly ? '/' : '(?:$|/)')) });
  }
  return (rel) => {
    let ignored = false;
    for (const r of rules) if (r.re.test(rel)) ignored = !r.neg;
    return ignored;
  };
}

const PROJECT_RULES = [
  {
    id: 'env-exposed', sev: 'critical',
    title: '.env secrets file would be published with your website',
    why: 'This .env file sits in a folder that gets uploaded as your website (or the project is a plain HTML site with no server). Anyone could download it at yoursite.com/.env.',
    fix: 'Move the .env out of the public folder, keep secrets only in server code, and change every password and key inside it.',
    check(p) {
      return p.files
        .filter((f) => ENV_NAME.test(f.name) && envHasValues(f.text) && (PUBLIC_DIR.test(f.name) || p.staticSite))
        .map((f) => ({ file: f.name, line: 1, snippet: f.name }));
    },
  },
  {
    id: 'env-not-ignored', sev: 'high',
    title: '.env file is not listed in .gitignore',
    why: 'If you push this project to GitHub, your passwords and keys go public. Bots scan GitHub for leaked keys within minutes.',
    fix: 'Add a line with .env to your .gitignore file. If it was already pushed, change every password and key inside it.',
    check(p) {
      const envs = p.paths.filter((x) => ENV_NAME.test(x) && !isSkippedPath(x));
      if (!envs.length) return [];
      // Picking single files usually leaves out the hidden .gitignore, so only judge whole folders.
      if (!p.paths.some((x) => x.includes('/'))) return [];
      const ignores = p.files.filter((f) => /(^|\/)\.gitignore$/.test(f.name))
        .map((f) => ({ dir: f.name.replace(/\.gitignore$/, ''), test: gitignoreMatcher(f.text), name: f.name }));
      const out = [];
      for (const env of envs) {
        const ok = ignores.some((g) => env.startsWith(g.dir) && g.test(env.slice(g.dir.length)));
        if (ok) continue;
        const usesGit = p.paths.some((x) => /(^|\/)\.git(\/|$)/.test(x));
        out.push({
          file: env, line: 1, sev: usesGit ? 'high' : 'medium',
          snippet: ignores.length ? `${env} is not covered by ${ignores.map((g) => g.name).join(', ')}` : 'No .gitignore file found in the uploaded folder',
        });
      }
      return out;
    },
  },
  {
    id: 'no-security-txt', sev: 'info',
    title: 'No security.txt file',
    why: 'security.txt (a web standard since 2022) tells people who find a bug how to report it to you, instead of selling it or posting it.',
    fix: 'Create /.well-known/security.txt with at least two lines: Contact: mailto:you@example.com and Expires: 2027-12-31T23:59:59Z (keep the date in the future).',
    real: 'Facebook, Google, Discord, Snapchat and LinkedIn all publish one. X/Twitter\'s expired on 1 Jan 2024.',
    check(p) {
      if (!p.files.some((f) => f.lang === 'html')) return [];
      if (p.paths.some((x) => /(^|\/)security\.txt$/i.test(x)) || p.files.some((f) => /security\.txt/.test(f.text) && /Contact:/.test(f.text))) return [];
      return [{ file: '(project)', line: 0, snippet: '' }];
    },
  },
];

function scanProject(rawFiles, paths = rawFiles.map((f) => f.name)) {
  const files = rawFiles.map((f) => ({ name: f.name, text: f.text, lang: f.lang || langOf(f.name) }));
  const hasServer = files.some((f) => f.lang === 'py' || f.lang === 'php' || APP_LANGS.includes(f.lang) || /(^|\/)package\.json$/.test(f.name) ||
    (f.lang === 'js' && /\brequire\s*\(|from\s+["'](?:node:|express|http|fs)|\.listen\s*\(/.test(f.text)));
  const p = { files, paths, staticSite: files.some((f) => f.lang === 'html') && !hasServer };
  const findings = [];
  for (const rule of PROJECT_RULES) {
    for (const hit of rule.check(p)) findings.push({ file: hit.file, line: hit.line, rule, sev: hit.sev || rule.sev, snippet: hit.snippet, note: '' });
  }
  if (!findings.length) return null;
  return { name: 'Whole project', lang: 'project', lineCount: 0, findings };
}

function findRule(id) {
  return LINE_RULES.find((r) => r.id === id) || FILE_RULES.find((r) => r.id === id) || PROJECT_RULES.find((r) => r.id === id);
}

/* ---------------------------------------------------------------------
   8. The scanner
   --------------------------------------------------------------------- */
function ruleApplies(rule, lang) {
  if (lang === 'env' || lang === 'gitignore') return false; // .env is the right place for secrets
  return rule.langs === '*' || rule.langs.includes(lang);
}

/** Cut a long line down to ~180 characters around the match. */
function makeSnippet(line, index) {
  const raw = line.replace(/\t/g, '  ');
  if (raw.length <= 180) return raw.trim();
  const start = Math.max(0, index - 70);
  const piece = raw.slice(start, start + 180);
  return (start > 0 ? '…' : '') + piece.trim() + (start + 180 < raw.length ? '…' : '');
}

/* ---------------------------------------------------------------------
   Privacy: SafeScan must never show (or put in the downloaded report) a
   secret from the user's files. Every snippet goes through one of these.
   --------------------------------------------------------------------- */
const hide = (val, keep = 3) => val.slice(0, keep) + '•'.repeat(Math.max(4, Math.min(8, val.length - keep)));

/** Used on every snippet: hides anything that is certainly a key or token. */
function maskKnownTokens(snippet) {
  return snippet
    .replace(/((?:AKIA|ASIA|sk_live_|sk_test_|rk_live_|rk_test_|sk-|gh[pousr]_|github_pat_|AIza|xox[abprs]-|SG\.|glpat-|npm_|hf_)[A-Za-z0-9_-]{0,2})[A-Za-z0-9_.-]{6,}/g, '$1••••••••')
    .replace(/\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{4,}/g, 'eyJ••••••••')                 // JWT login tokens
    .replace(/(:\/\/[^/\s:@"'`]+:)[^@\s"'`/]{2,}@/g, '$1••••••••@')                   // passwords inside URLs
    .replace(/-----BEGIN ([A-Z ]*)PRIVATE KEY-----[\s\S]*/, '-----BEGIN $1PRIVATE KEY----- ••••••••');
}

/** Used on lines where a secret was found: hides every value on the line. */
function maskSecrets(snippet) {
  return maskKnownTokens(snippet)
    .replace(/(["'`])([^"'`\s]{6,})\1/g, (all, q, val) => q + hide(val) + q)                 // "value"
    .replace(/>([^<>\s]{6,})</g, (all, val) => '>' + hide(val) + '<')                         // <string>value</string>
    .replace(/\b(passw\w*|pwd|token|secret|api ?key)(\s*(?:is|=|:)\s*)([^\s"'`<>,;]{3,})/gi,  // password is hunter2
      (all, k, sep, val) => k + sep + hide(val, 2))
    .replace(/^(\s*(?:export\s+)?[A-Za-z0-9_]+\s*=\s*)(\S{1,3})\S*/, '$1$2••••••••');           // KEY=value
}

const SINK_RULES = ['inner-html', 'insert-adjacent', 'document-write', 'eval', 'jquery-html'];

function scanFile(name, text, forcedLang) {
  const lang = forcedLang || langOf(name);
  if (!lang || lang === 'gitignore') return null;
  const lines = text.split(/\r?\n/);
  const minified = /\.min\.(?:js|css)$/i.test(name) || (text.length > 3000 && text.length / lines.length > 400);
  const views = makeViews(text, lang);
  const ctx = { name, lang, text, lines, ...views };
  const findings = [];

  // Lines the author marked as checked: "safescan-ignore" on the line, or between
  // "safescan-ignore-start" and "safescan-ignore-end" comments.
  const ignored = new Set();
  let inIgnore = false;
  lines.forEach((l, i) => {
    if (/safescan-ignore-start/.test(l)) inIgnore = true;
    if (inIgnore || /safescan-ignore(?!-)/.test(l)) ignored.add(i + 1);
    if (/safescan-ignore-end/.test(l)) inIgnore = false;
  });

  // --- line rules ---
  lines.forEach((rawLine, i) => {
    if (!rawLine.trim() || ignored.has(i + 1)) return;
    const huge = rawLine.length > 20000;
    const info = { raw: rawLine, nc: views.nc[i] || '', co: views.co[i] || '', i, ctx };
    for (const rule of LINE_RULES) {
      if (!ruleApplies(rule, lang)) continue;
      // Minified or giant lines: only look for leaked keys, the rest is unreadable.
      if ((minified || huge) && rule.view !== 'raw') continue;
      const line = rule.view === 'raw' ? rawLine : rule.view === 'strings' ? info.nc : info.co;
      const m = rule.re.exec(line);
      if (!m) continue;
      if (rule.when && !rule.when(line, m, info)) continue;
      findings.push({ file: name, line: i + 1, rule, sev: rule.sev, snippet: makeSnippet(rawLine, m.index), note: '' });
    }
  });

  // --- whole-file rules ---
  if (!minified) {
    for (const rule of FILE_RULES) {
      if (!ruleApplies(rule, lang)) continue;
      for (const hit of rule.check(ctx)) {
        if (ignored.has(hit.line)) continue;
        findings.push({ file: name, line: hit.line, rule, sev: rule.sev, snippet: makeSnippet(lines[hit.line - 1] || '', 0), note: hit.note || '' });
      }
    }
  }

  // Privacy: if a secret was found on a line, hide the values in EVERY finding for that line
  // (not only the secret one); all other snippets still have known key formats hidden.
  const secretLines = new Set(findings.filter((f) => f.rule.secret).map((f) => f.line));
  for (const f of findings) f.snippet = secretLines.has(f.line) ? maskSecrets(f.snippet) : maskKnownTokens(f.snippet);

  // Keep only the most specific finding when two rules describe the same line.
  const linesWith = (ids) => new Set(findings.filter((f) => ids.includes(f.rule.id)).map((f) => f.line));
  const specific = linesWith(['aws-key', 'service-token', 'private-key']);
  const phpSql = linesWith(['php-sql-input']);
  const pwHash = linesWith(['password-fast-hash']);
  const urlSink = linesWith(['source-to-sink', 'source-to-sink-var']);
  let cleaned = findings.filter((f) =>
    !(f.rule.id === 'hardcoded-secret' && specific.has(f.line)) &&
    !(f.rule.id === 'sql-concat' && phpSql.has(f.line)) &&
    !(f.rule.id === 'weak-hash' && pwHash.has(f.line)) &&
    !(SINK_RULES.includes(f.rule.id) && urlSink.has(f.line)) &&
    !(f.rule.id === 'source-to-sink-var' && findings.some((g) => g.rule.id === 'source-to-sink' && g.line === f.line)));

  // README / docs: example keys are usually fake, so a found key is a "check this", not an alarm.
  if (lang === 'text' && /\.(?:md|markdown|txt|rst|adoc)$/i.test(name)) {
    cleaned = cleaned.map((f) => (SEVERITIES.indexOf(f.sev) < SEVERITIES.indexOf('medium')
      ? { ...f, sev: 'medium', note: 'This is in a documentation file: only a real problem if the value is a real key or password.' } : f));
  }

  // Test files are never sent to visitors.
  if (isTestPath(name)) {
    cleaned = cleaned.map((f) => {
      const cap = f.rule.secret ? 'medium' : 'info';
      const sev = SEVERITIES.indexOf(f.sev) < SEVERITIES.indexOf(cap) ? cap : f.sev;
      const note = f.rule.secret
        ? 'This is in a test file: only a real problem if the value is a real key or password.'
        : 'This is in a test file, which visitors never run, so it is only listed as a tip.';
      return { ...f, sev, note: f.note ? f.note + ' ' + note : note };
    });
  }

  cleaned.sort((a, b) => SEVERITIES.indexOf(a.sev) - SEVERITIES.indexOf(b.sev) || a.line - b.line);
  return {
    name, lang, lineCount: lines.length, findings: cleaned,
    note: minified ? 'Minified file: only checked for leaked keys and passwords. Scan the original (unminified) source to check the rest.' : '',
  };
}

/** Scan a list of files plus the whole-project checks. */
function scanAll(rawFiles, paths = rawFiles.map((f) => f.name), opts = {}) {
  const results = rawFiles.map((f) => scanFile(f.name, f.text, f.lang)).filter(Boolean);
  if (opts.pasted) return results;
  // A protection set up in another file (helmet in app.js, a limiter module…) still counts.
  const serverText = rawFiles.filter((f) => !isTestPath(f.name) && ['js', 'py', 'php', 'config'].includes(f.lang || langOf(f.name))).map((f) => f.text).join('\n');
  const covered = {
    'no-csp': /Content-Security-Policy|helmet\s*\(/i.test(serverText),
    'no-rate-limit': /rate.?limit|limiter|throttl|slowDown|brute|turnstile|captcha/i.test(serverText),
    'no-security-headers': /helmet|Strict-Transport-Security|Content-Security-Policy/i.test(serverText),
  };
  for (const r of results) r.findings = r.findings.filter((x) => !covered[x.rule.id]);
  const proj = scanProject(rawFiles, paths);
  if (proj) results.unshift(proj);
  return results;
}

/** 100 = nothing found. Each distinct problem costs points; repeats cost a little more. */
function scoreResults(files) {
  const perRule = new Map();
  for (const f of files) for (const x of f.findings) {
    const key = x.rule.id + '|' + x.sev;
    perRule.set(key, (perRule.get(key) || 0) + 1);
  }
  let penalty = 0;
  for (const [key, count] of perRule) {
    const w = SEV_INFO[key.split('|')[1]].weight;
    penalty += w + Math.min(count - 1, 10) * Math.ceil(w / 5);
  }
  return Math.max(0, Math.round(100 - penalty));
}

function gradeFor(score, counts) {
  if (counts.critical) return { grade: 'F', label: 'Fix right away', color: 'var(--critical)',
    text: 'There is at least one critical problem. Someone could break in or steal secrets with very little effort. Fix the red items first.' };
  if (score >= 90) return { grade: 'A', label: 'Looking solid', color: 'var(--accent)',
    text: 'No serious risks were spotted. Have a look at the smaller tips below to make it even stronger.' };
  if (score >= 75) return { grade: 'B', label: 'Pretty good', color: 'var(--low)',
    text: 'A few things to tidy up, but nothing that screams "easy target". Work through the list below.' };
  if (score >= 55) return { grade: 'C', label: 'Needs work', color: 'var(--medium)',
    text: 'There are real weak spots a hacker could use. Fix the high-priority items before you publish.' };
  if (score >= 35) return { grade: 'D', label: 'Risky', color: 'var(--high)',
    text: 'Several serious problems were found. Please fix the top items before putting this online.' };
  return { grade: 'F', label: 'Very risky', color: 'var(--critical)',
    text: 'Lots of serious problems. Don\'t publish this yet. Start at the top of the list below.' };
}

function countBySeverity(files) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of files) for (const x of f.findings) counts[x.sev]++;
  return counts;
}

/** Group findings by rule (and severity) for the "Improvements to make" list. */
function topFixes(files) {
  const map = new Map();
  for (const f of files) for (const x of f.findings) {
    const key = x.rule.id + '|' + x.sev;
    const entry = map.get(key) || { rule: x.rule, sev: x.sev, count: 0, files: new Set(), first: x };
    entry.count++;
    entry.files.add(f.name);
    map.set(key, entry);
  }
  return [...map.values()].sort((a, b) =>
    SEVERITIES.indexOf(a.sev) - SEVERITIES.indexOf(b.sev) || b.count - a.count);
}

/* ---------------------------------------------------------------------
   9. Sample project (deliberately full of mistakes)
   --------------------------------------------------------------------- */
// safescan-ignore-start (this sample is wrong on purpose, to show what SafeScan finds)
const SAMPLE_FILES = [
  {
    name: 'sample-site/index.html',
    text: `<!DOCTYPE html>
<html>
<head>
  <title>My Shop</title>
  <script src="https://cdn.example-cdn.com/jquery-3.7.1.min.js"></script>
  <link rel="stylesheet" href="http://example.com/theme.css">
</head>
<body>
  <!-- TODO: remove admin login before launch. admin password is in app.js -->
  <form action="/login">
    <input name="user">
    <input type="password" name="pw">
    <button onclick="login()">Log in</button>
  </form>
  <a href="https://partner-site.com" target="_blank">Our partner</a>
  <div id="welcome"></div>
  <script src="app.js"></script>
</body>
</html>`,
  },
  {
    name: 'sample-site/app.js',
    text: `const apiKey = "sk_live_51Hq8ZtR2mXv4Kp9LbN3cWy7";
const adminPassword = "hunter2024!";

function showWelcome() {
  const name = new URLSearchParams(location.search).get("name");
  document.getElementById("welcome").innerHTML = "Hello " + name;
}

function login(user, pw) {
  const query = "SELECT * FROM users WHERE name = '" + user + "' AND pw = '" + pw + "'";
  localStorage.setItem("authToken", makeToken());
  console.log("logging in", user, pw);
}

function makeToken() {
  return Math.random().toString(36).slice(2); // reset token
}

window.addEventListener("message", (event) => {
  eval(event.data);
});

setTimeout("showWelcome()", 100);`,
  },
  {
    name: 'sample-site/server.py',
    text: `import subprocess, pickle
from flask import Flask, request
app = Flask(__name__)

@app.route("/ping")
def ping():
    host = request.args.get("host")
    return subprocess.check_output("ping -c 1 " + host, shell=True)

@app.route("/load")
def load():
    return str(pickle.loads(request.data))

if __name__ == "__main__":
    app.run(debug=True)`,
  },
  {
    name: 'sample-site/server.js',
    text: `const express = require("express");
const crypto = require("crypto");
const app = express();

app.post("/login", (req, res) => {
  const user = db.findUser(req.body.email);
  if (!user) return res.status(404).send("User not found");
  const hash = crypto.createHash("md5").update(req.body.password).digest("hex");
  if (hash !== user.passwordHash) return res.status(401).send("Wrong password");
  console.log("login ok", req.body.password);
  res.cookie("session", makeSession(user), { httpOnly: false });
  res.send("Welcome back!");
});

app.post("/signup", (req, res) => {
  if (req.body.password.length < 4) return res.send("Password too short");
  db.saveUser(req.body.email, req.body.password);
});

app.listen(3000);`,
  },
  { name: 'sample-site/.env', text: 'DB_PASSWORD=SuperSecret2026\nSTRIPE_KEY=not-a-real-key-123' },
];
// safescan-ignore-end

/* ---------------------------------------------------------------------
   10. Page / UI code (only runs in a browser)
   --------------------------------------------------------------------- */
if (typeof document !== 'undefined') {
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text; // textContent = never runs as HTML
    return n;
  };

  const state = { files: [], skipped: 0, filter: new Set(SEVERITIES) };

  /* ----- tabs ----- */
  const tabs = [$('tab-upload'), $('tab-paste')];
  tabs.forEach((tab) => tab.addEventListener('click', () => {
    tabs.forEach((t) => {
      const on = t === tab;
      t.classList.toggle('active', on);
      t.setAttribute('aria-selected', String(on));
      $(t.getAttribute('aria-controls')).hidden = !on;
    });
  }));

  /* ----- collecting files ----- */
  async function readFileList(entries) {
    // entries: [{ path, file }]
    const out = [];
    let skipped = 0, capped = 0;
    const paths = entries.map((e) => e.path);
    for (const { path, file, dir } of entries) {
      // node_modules, .git etc. are other people's code: ignore quietly instead of calling them "skipped".
      if (dir || isSkippedPath(path)) continue;
      if (!langOf(path) || file.size > MAX_FILE_BYTES) { skipped++; continue; }
      if (out.length >= MAX_FILES) { capped++; continue; }
      try {
        const text = await file.text();
        if (looksBinary(text)) { skipped++; continue; } // e.g. a compiled file with an unusual extension
        out.push({ name: path, text });
      } catch { skipped++; }
    }
    return { files: out, skipped, capped, paths };
  }

  function fromInput(input) {
    return [...input.files].map((f) => ({ path: f.webkitRelativePath || f.name, file: f }));
  }

  // Walk dropped folders (Chrome, Edge, Safari, Firefox all support webkitGetAsEntry).
  async function walkEntry(entry, prefix, out) {
    if (entry.isFile) {
      const file = await new Promise((res, rej) => entry.file(res, rej));
      out.push({ path: prefix + entry.name, file });
    } else if (entry.isDirectory) {
      // Don't read these folders, but remember they exist (a .git folder means the project uses git).
      if (SKIP_DIRS.includes(entry.name)) { out.push({ path: prefix + entry.name + '/', dir: true }); return; }
      const reader = entry.createReader();
      let batch;
      do {
        batch = await new Promise((res, rej) => reader.readEntries(res, rej));
        for (const child of batch) await walkEntry(child, prefix + entry.name + '/', out);
      } while (batch.length);
    }
  }

  async function fromDrop(dt) {
    const items = [...(dt.items || [])].map((i) => i.webkitGetAsEntry && i.webkitGetAsEntry()).filter(Boolean);
    if (!items.length) return [...dt.files].map((f) => ({ path: f.name, file: f }));
    const out = [];
    for (const entry of items) await walkEntry(entry, '', out);
    return out;
  }

  /* ----- run a scan ----- */
  async function runScan(getEntries) {
    showError('');
    $('results').hidden = true;
    $('progress').hidden = false;
    $('progress-text').textContent = 'Reading your files…';
    try {
      const entries = await getEntries();
      const { files, skipped, capped = 0, paths } = Array.isArray(entries) && entries.length && entries[0].text !== undefined
        ? { files: entries, skipped: 0, paths: entries.map((f) => f.name) }
        : await readFileList(entries);

      if (!files.length) {
        $('progress').hidden = true;
        showError(skipped
          ? `None of those files could be checked (${skipped} skipped). SafeScan reads any text or code file up to 2 MB, but not images, videos, fonts, zip files or compiled apps.`
          : 'No files were found. Try choosing them again.');
        return;
      }

      $('progress-text').textContent = `Checking ${files.length} file${files.length === 1 ? '' : 's'} for security problems…`;
      await new Promise((r) => setTimeout(r, 350)); // let the spinner paint

      // Whole-project checks only make sense when real files (not pasted code) were given.
      const pasted = files.length === 1 && files[0].name.startsWith('pasted-code.');
      state.files = await scanFiles(files, paths, pasted);
      state.skipped = skipped;
      state.capped = capped;
      state.filter = new Set(SEVERITIES);
      render();
    } catch (err) {
      showError('Something went wrong while reading the files: ' + err.message);
    } finally {
      $('progress').hidden = true;
    }
  }

  /* ----- SafeScan API -----
     Opened with "npm start" (http://localhost:8080), the page sends the code to the
     SafeScan API running on this same computer. Opened as a file, or if the API stops,
     the same scanner runs right here in the browser, so the dropzone always works. */
  const api = { online: false };

  function setApiStatus(mode, text) {
    const box = $('api-status');
    box.className = 'api-status ' + mode;
    $('api-status-text').textContent = text;
  }

  async function checkApi() {
    if (!/^https?:$/.test(location.protocol)) {
      setApiStatus('offline', 'Offline mode: checking right here in your browser. To use the SafeScan API, run "npm start" in the project folder and open http://localhost:8080');
      return;
    }
    try {
      const r = await fetch('/api/health', { cache: 'no-store', credentials: 'omit', signal: AbortSignal.timeout(3000) });
      const h = r.ok ? await r.json() : null;
      if (!h || !h.ok) throw new Error('no API');
      api.online = true;
      setApiStatus('online', `SafeScan API connected (version ${h.version}, ${h.rules} checks). Scans run on this computer only, at ${location.host}.`);
    } catch {
      api.online = false;
      setApiStatus('offline', 'SafeScan API not found, so scans run here in your browser (same checks). Start it with "npm start" and open http://localhost:8080');
    }
  }

  async function scanFiles(files, paths, pasted) {
    state.engine = 'browser';
    if (api.online) {
      try {
        const r = await fetch('/api/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ files, paths, pasted }),
          cache: 'no-store',
          credentials: 'omit',
        });
        const data = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(data.error || 'HTTP ' + r.status);
        // The API sends rule ids; turn them back into the full rules (with their fix advice).
        const results = data.files.map((f) => ({
          ...f,
          findings: f.findings.map(({ ruleId, title, why, fix, ...x }) => ({ ...x, rule: findRule(ruleId) })),
        }));
        if (results.some((f) => f.findings.some((x) => !x.rule))) throw new Error('the API is a different version than this page');
        state.engine = 'api';
        return results;
      } catch (err) {
        setApiStatus('error', `The SafeScan API did not answer (${err.message}), so this scan ran in your browser instead. Same checks, same results.`);
        api.online = false;
        setTimeout(checkApi, 5000); // try to reconnect for the next scan
      }
    }
    return scanAll(files, paths, { pasted });
  }

  checkApi();

  function showError(msg) {
    $('error').textContent = msg;
    $('error').hidden = !msg;
  }

  /* ----- inputs ----- */
  $('file-input').addEventListener('change', (e) => { const list = fromInput(e.target); e.target.value = ''; runScan(async () => list); });
  $('folder-input').addEventListener('change', (e) => { const list = fromInput(e.target); e.target.value = ''; runScan(async () => list); });
  $('sample-btn').addEventListener('click', () => runScan(async () => SAMPLE_FILES));

  const dz = $('dropzone');
  ['dragenter', 'dragover'].forEach((t) => dz.addEventListener(t, (e) => { e.preventDefault(); dz.classList.add('drag'); }));
  // Only un-highlight when the pointer really leaves the box (not when it moves over the text inside it).
  dz.addEventListener('dragleave', (e) => { e.preventDefault(); if (!dz.contains(e.relatedTarget)) dz.classList.remove('drag'); });
  dz.addEventListener('drop', (e) => { e.preventDefault(); dz.classList.remove('drag'); });
  // Clicking anywhere in the box (except its buttons) opens the file picker.
  dz.addEventListener('click', (e) => { if (!e.target.closest('label, button, input, .api-status')) $('file-input').click(); });
  dz.addEventListener('drop', (e) => { const dt = e.dataTransfer; const p = fromDrop(dt); runScan(() => p); });
  dz.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); $('file-input').click(); } });
  // Stop the browser opening a file if it is dropped outside the box.
  window.addEventListener('dragover', (e) => e.preventDefault());
  window.addEventListener('drop', (e) => e.preventDefault());

  $('paste-btn').addEventListener('click', () => {
    const text = $('paste-area').value;
    if (!text.trim()) { showError('Paste some code into the box first.'); return; }
    let lang = $('paste-lang').value;
    if (lang === 'auto') lang = detectLang(text);
    const ext = { html: 'html', js: 'js', css: 'css', php: 'php', py: 'py', swift: 'swift', kotlin: 'kt', java: 'java', c: 'c', csharp: 'cs', go: 'go', rust: 'rs', ruby: 'rb', shell: 'sh', dart: 'dart', text: 'txt' }[lang] || 'txt';
    runScan(async () => [{ name: 'pasted-code.' + ext, text, lang }]);
  });

  function detectLang(text) {
    if (/<\?php|\$_(GET|POST)/.test(text)) return 'php';
    if (/^\s*import (?:SwiftUI|UIKit|Foundation|Combine|AppKit)\b|\bfunc \w+\([^)]*\)\s*(?:->|\{)|\bguard let\b|@State\b/m.test(text)) return 'swift';
    if (/^\s*package main\b|\bfunc \w+\([^)]*\)\s*\w*\s*\{|:= /m.test(text)) return 'go';
    if (/\bfun \w+\(|^\s*val \w+\s*[:=]/m.test(text)) return 'kotlin';
    if (/\bpublic (?:static )?(?:class|void)\b|System\.out\.println/.test(text)) return 'java';
    if (/^#include\s*[<"]/m.test(text)) return 'c';
    if (/^\s*using System\b|\bnamespace \w+[\s;{]/m.test(text)) return 'csharp';
    if (/^#!.*\b(?:ba|z)?sh\b/.test(text)) return 'shell';
    if (/^\s*(?:require ['"]|def \w+[^:]*$|end\s*$)/m.test(text) && /^\s*end\s*$/m.test(text)) return 'ruby';
    if (/<(!doctype|html|head|body|div|form|script|p|a|span|section)\b/i.test(text)) return 'html';
    if (/^\s*(def |import \w+|from [\w.]+ import|class \w+\s*(\(|:))/m.test(text) && !/[;{}]\s*$/m.test(text)) return 'py';
    if (/^[^{}()=;]*\{[^{}]*:[^{}]*;?[^{}]*\}/m.test(text) && !/\b(function|const|let|var|=>)\b/.test(text)) return 'css';
    return 'js';
  }

  /** Privacy: forget everything about the last scan (results, snippets, pasted code). */
  function wipe() {
    state.files = [];
    state.skipped = 0;
    state.capped = 0;
    for (const id of ['fixes', 'files', 'chips']) $(id).replaceChildren();
    for (const id of ['score-num', 'grade', 'verdict-text', 'scan-meta']) $(id).textContent = '';
    $('paste-area').value = '';
    $('file-input').value = '';
    $('folder-input').value = '';
    $('results').hidden = true;
  }

  $('reset-btn').addEventListener('click', () => {
    wipe();
    $('input-card').scrollIntoView({ behavior: 'smooth' });
  });
  // Also wipe when the tab is closed or left, so the browser's back/forward cache keeps nothing.
  window.addEventListener('pagehide', wipe);

  $('export-btn').addEventListener('click', () => {
    const blob = new Blob([buildReport()], { type: 'text/markdown' });
    const a = el('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'safescan-report.md';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });

  /* ----- rendering ----- */
  function render() {
    const files = state.files;
    const counts = countBySeverity(files);
    const score = scoreResults(files);
    const g = gradeFor(score, counts);
    const total = Object.values(counts).reduce((a, b) => a + b, 0);
    const lines = files.reduce((a, f) => a + f.lineCount, 0);

    // score ring
    $('score-num').textContent = String(score);
    const ring = $('ring-fg');
    ring.style.stroke = g.color;
    ring.style.strokeDashoffset = '326.73';
    requestAnimationFrame(() => requestAnimationFrame(() => {
      ring.style.strokeDashoffset = String(326.73 * (1 - score / 100));
    }));
    $('grade').textContent = `Grade ${g.grade} · ${g.label}`;
    $('grade').style.color = g.color;
    $('verdict-text').textContent = g.text;
    $('scan-meta').textContent =
      `${files.length} file${files.length === 1 ? '' : 's'} · ${lines.toLocaleString()} lines checked · ${total} issue${total === 1 ? '' : 's'} found` +
      (state.skipped ? ` · ${state.skipped} file${state.skipped === 1 ? '' : 's'} skipped (images, other types or over 2 MB)` : '') +
      (state.capped ? ` · ${state.capped} more file${state.capped === 1 ? '' : 's'} not checked: the limit is ${MAX_FILES} files per scan` : '') +
      (state.engine === 'api' ? ' · checked by the SafeScan API' : ' · checked in your browser');

    // severity chips (click to filter)
    const chips = $('chips');
    chips.replaceChildren();
    for (const sev of SEVERITIES) {
      const chip = el('button', `chip sev-${sev}` + (state.filter.has(sev) ? '' : ' off'));
      chip.type = 'button';
      chip.setAttribute('aria-pressed', String(state.filter.has(sev)));
      chip.append(el('span', 'dot'), document.createTextNode(SEV_INFO[sev].label), el('span', 'n', String(counts[sev])));
      chip.addEventListener('click', () => {
        if (state.filter.has(sev)) state.filter.delete(sev); else state.filter.add(sev);
        renderLists();
        chip.classList.toggle('off', !state.filter.has(sev));
        chip.setAttribute('aria-pressed', String(state.filter.has(sev)));
      });
      chips.append(chip);
    }

    renderLists();
    $('results').hidden = false;
    $('results').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function renderLists() {
    const show = (f) => state.filter.has(f.sev);

    // Improvements
    const fixes = $('fixes');
    fixes.replaceChildren();
    const groups = topFixes(state.files).filter((g) => state.filter.has(g.sev));
    if (!groups.length) {
      const anything = state.files.some((f) => f.findings.length);
      fixes.append(el('li', 'empty' + (anything ? '' : ' great'),
        anything ? 'Nothing at the selected levels. Turn on more filters above.' : '🎉 No problems found. Nice work!'));
      fixes.lastChild.style.border = 'none';
      fixes.lastChild.style.background = 'none';
      fixes.lastChild.style.paddingLeft = '16px';
    }
    for (const g of groups) {
      const li = el('li', `sev-${g.sev}`);
      const head = el('div', 'fix-head');
      head.append(el('span', 'badge', SEV_INFO[g.sev].label), el('strong', '', g.rule.title));
      const where = g.files.size === 1
        ? `${g.count}× in ${[...g.files][0]}`
        : `${g.count}× across ${g.files.size} files`;
      head.append(el('span', 'fix-count', where));
      const how = el('p', 'how', '→ ' + g.rule.fix);
      li.append(head, el('p', '', g.rule.why), how);
      if (g.rule.real) li.append(el('p', 'real', '📰 ' + g.rule.real));
      fixes.append(li);
    }

    // Per file
    const box = $('files');
    box.replaceChildren();
    const sorted = [...state.files].sort((a, b) => worst(a) - worst(b) || b.findings.length - a.findings.length);
    for (const f of sorted) {
      const visible = f.findings.filter(show);
      const d = el('details', 'file');
      if (visible.length && sorted.length <= 6) d.open = true;
      const sum = el('summary');
      sum.append(el('span', 'file-name', f.name));
      const fc = el('span', 'file-counts');
      // A minified file was only partly checked, so don't promise "no problems".
      if (!f.findings.length) fc.append(el('span', 'file-ok', f.note ? '✓ no leaked keys (partly checked)' : '✓ no problems'));
      for (const sev of SEVERITIES) {
        const n = visible.filter((x) => x.sev === sev).length;
        if (n) { const b = el('span', `badge sev-${sev}`, String(n)); b.title = `${n} ${SEV_INFO[sev].label}`; fc.append(b); }
      }
      sum.append(fc);
      d.append(sum);
      if (f.note) { d.append(el('p', 'meta', f.note)); if (sorted.length <= 6) d.open = true; }
      for (const x of visible) {
        const item = el('div', `finding sev-${x.sev}`);
        const h = el('div', 'finding-head');
        h.append(el('span', 'badge', SEV_INFO[x.sev].label), el('strong', '', x.rule.title), el('span', 'line', x.line ? `${f.lang === 'project' ? x.file + ' · ' : ''}line ${x.line}` : 'whole project'));
        item.append(h);
        if (x.snippet) item.append(el('pre', 'snippet', x.snippet));
        if (x.note) item.append(el('p', 'meta', x.note));
        const why = el('p', 'why'); why.append(el('span', 'label', 'Why it matters: '), document.createTextNode(x.rule.why));
        const fix = el('p', 'fixtxt'); fix.append(el('span', 'label', 'How to fix: '), document.createTextNode(x.rule.fix));
        item.append(why, fix);
        if (x.rule.real) { const r = el('p', 'real'); r.append(el('span', 'label', '📰 Real world: '), document.createTextNode(x.rule.real)); item.append(r); }
        d.append(item);
      }
      box.append(d);
    }
  }

  function worst(file) {
    const idx = file.findings.map((x) => SEVERITIES.indexOf(x.sev));
    return idx.length ? Math.min(...idx) : 99;
  }

  function buildReport() {
    const files = state.files;
    const counts = countBySeverity(files);
    const score = scoreResults(files);
    const g = gradeFor(score, counts);
    const out = [];
    out.push('# SafeScan security report', '');
    out.push(`Date: ${new Date().toLocaleString()}`, '');
    out.push(`**Score: ${score}/100 — Grade ${g.grade} (${g.label})**`, '', g.text, '');
    out.push(SEVERITIES.map((s) => `${SEV_INFO[s].label}: ${counts[s]}`).join(' · '), '');
    out.push('## Improvements to make (most dangerous first)', '');
    topFixes(files).forEach((t, i) => {
      out.push(`${i + 1}. **[${SEV_INFO[t.sev].label}] ${t.rule.title}** (${t.count}× in ${[...t.files].join(', ')})`);
      out.push(`   - Why: ${t.rule.why}`);
      out.push(`   - Fix: ${t.rule.fix}`);
      if (t.rule.real) out.push(`   - Real world: ${t.rule.real}`);
    });
    out.push('', '## Every problem, file by file', '');
    for (const f of files) {
      out.push(`### ${f.name}`, '');
      if (f.note) out.push(`_${f.note}_`, '');
      if (!f.findings.length) { out.push(f.note ? 'No leaked keys found.' : 'No problems found.', ''); continue; }
      for (const x of f.findings) {
        out.push(`- **${x.line ? 'Line ' + x.line : 'Project'}** [${SEV_INFO[x.sev].label}] ${x.rule.title}`);
        if (x.snippet) out.push('  ```', '  ' + x.snippet, '  ```');
      }
      out.push('');
    }
    out.push('---', 'SafeScan checks for known risky patterns. It can miss problems and can flag safe code, so treat it as a first check, not a guarantee.');
    return out.join('\n');
  }
}

/* Let the scanner be tested from Node.js too. */
if (typeof module !== 'undefined') {
  module.exports = {
    scanFile, scanProject, scanAll, scoreResults, countBySeverity, topFixes, gradeFor, gitignoreMatcher, SAMPLE_FILES,
    findRule, ALL_RULES: [...LINE_RULES, ...FILE_RULES, ...PROJECT_RULES], MAX_FILES, MAX_FILE_BYTES,
  };
}
