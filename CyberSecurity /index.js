/* =====================================================================
   Security Lessons: all research data lives here and is drawn onto the
   page with JavaScript. Facts come from the research report in
   reports/Social media cybersecurity practices.md (checked Dec 2026).
   ===================================================================== */
'use strict';

/* ------------------------------ DATA ------------------------------ */

const STATS = [
  { num: '2.3%', text: 'of active Twitter accounts used two-step login in late 2020, when it was optional.' },
  { num: '−50%', text: 'drop in account takeovers after Google switched 2-Step Verification on for 150M+ users.' },
  { num: '94.72%', text: 'of real-world Content-Security-Policies could be bypassed (Google study, 2016).' },
  { num: '$17.1M', text: 'paid by Google to 747 bug hunters in 2025. Meta paid over $4M.' },
];

const PLATFORMS = [
  {
    id: 'meta', name: 'Meta', icon: '📘', sub: 'Facebook · Instagram · WhatsApp · Messenger',
    login: [
      'Authenticator apps, SMS codes and security keys',
      'Passkeys: WhatsApp (Android, Oct 2023), Facebook (June 2025)',
      'Testing video-selfie account recovery since Oct 2024',
      'Security Checkup shows "where you\'re logged in" + login alerts',
    ],
    messages: [
      'WhatsApp: end-to-end encrypted by default since 2016',
      'Messenger: E2EE by default for personal chats from Dec 2023',
      'Instagram DMs: opt-in E2EE was removed on 8 May 2026',
      'Key transparency: WhatsApp (2023), Messenger (2025)',
    ],
    web: [
      'XHP (2010) escapes all variables automatically, and inspired React\'s JSX',
      'Zoncolan scans 100M+ lines of code in under 30 minutes',
      'Sends X-Frame-Options: DENY; facebook.com is HSTS-preloaded',
      'CSP is a long allow-list, weaker than YouTube\'s',
    ],
    bounty: ['Paid over $4M in 2025 (about 800 valid reports out of 13,000)', 'Over $25M paid in total', 'security.txt: ✅ published'],
    incidents: [
      '2018 "View As" bug: ~30M login tokens stolen',
      '2019 passwords stored in plain text → €91M fine (2024)',
      '2018–19 contact importer abused → 533M users scraped, €265M fine',
      '2019 FTC $5 billion penalty; 2023 €1.2B fine for EU→US data transfers',
    ],
    lesson: 'Even huge security teams slip on "boring" things like logs and lookup features. Regulators now fine bad design, not just hacks.',
  },
  {
    id: 'google', name: 'Google / YouTube', icon: '▶️', sub: 'Google accounts · YouTube · Google Messages',
    login: [
      'Switched on 2-Step Verification automatically for 150M+ users (and 2M+ YouTube creators). Takeovers fell 50%',
      'Passkeys made the default sign-in in Oct 2023',
      '400M+ accounts had used passkeys by May 2024',
      '2019 study: even SMS codes blocked 100% of bots and 96% of bulk phishing',
    ],
    messages: [
      'Google Messages: Android-to-Android chats are E2EE',
      'iPhone-to-Android RCS E2EE in beta since May 2026',
      'YouTube: no E2EE messaging found',
    ],
    web: [
      'YouTube uses a strict nonce-based CSP plus Trusted Types',
      'Trusted Types blocks dangerous innerHTML unless the value is cleaned first',
      'Tricorder shows bug warnings right inside code review',
      'Created the SLSA framework (2021) to secure its software supply chain',
    ],
    bounty: ['Record $17.1M paid to 747 researchers in 2025', 'Top single reward: $250,000', '$81.6M paid since 2010', 'security.txt: ✅ published'],
    incidents: ['No major breach covered in this research. Google is mostly the example of what to do right.'],
    lesson: 'Turn security on for people instead of asking them to. Defaults beat advice.',
  },
  {
    id: 'x', name: 'X / Twitter', icon: '✖️', sub: 'x.com (formerly twitter.com)',
    login: [
      'Only 2.3% (2020) → 2.6% (2021) of accounts used 2FA',
      'March 2023: SMS 2FA limited to paying subscribers',
      'Passkeys added in 2024',
      'Users had to re-register security keys by 10 Nov 2025 when twitter.com was retired',
    ],
    messages: [
      'X Chat claims E2EE, but keys are stored on X\'s servers behind a 4-digit PIN',
      'No forward secrecy',
      'X admits "a malicious insider or X itself" could compromise chats',
    ],
    web: [
      'HTTPS by default for everyone by Feb 2012 (after Firesheep in 2010)',
      'Uses an anti-CSRF token cookie called ct0',
      'CSP is an allow-list, with frame-ancestors set',
      'July 2023: daily reading limits to fight scraping (loosened the same day)',
    ],
    bounty: ['Runs its bug bounty on HackerOne', 'security.txt: ⚠️ expired on 1 Jan 2024'],
    incidents: [
      '2018: bug wrote passwords to an internal log. 330M+ users told to change passwords',
      '2020: phone scammers tricked 4 employees, then used admin tools to hijack celebrity accounts (~$118K stolen)',
      '2021–22: API revealed which account owned an email/phone → 5.4M accounts collected',
    ],
    lesson: 'Protect your own staff and admin tools as hard as your users. The 2020 hack used "no malware, no exploits, and no backdoors".',
  },
  {
    id: 'tiktok', name: 'TikTok', icon: '🎵', sub: 'tiktok.com and apps',
    login: ['Passkeys on iOS since July 2023'],
    messages: [
      'March 2026: publicly refused to add E2EE to DMs, citing child safety',
      'Uses "standard encryption" that authorised staff can access',
    ],
    web: [
      'Uses an anti-CSRF token cookie called tt_csrf_token',
      'CSP is a long allow-list',
      'tiktok.com is no longer on the HSTS preload list',
    ],
    bounty: ['Runs its bug bounty on HackerOne', 'security.txt: ❌ no valid file found'],
    incidents: [
      '2020: Check Point found XSS and SMS-link spoofing bugs',
      '2022: one-click Android account takeover bug (CVE-2022-28799, found by Microsoft)',
      '2024: zero-day where just opening a DM hijacked accounts, including CNN\'s',
      '2025: €530M fine because staff in China could access European data',
    ],
    lesson: 'Treat every link and message users send as hostile, even inside your own app.',
  },
  {
    id: 'discord', name: 'Discord', icon: '🎮', sub: 'discord.com and apps',
    login: [
      'Security keys and Face ID / Touch ID-style login (WebAuthn) for all users since late 2023',
      '"ONLY discord.com can request you to login with WebAuthn". Keys are locked to one site, so phishing fails',
    ],
    messages: [
      'All voice and video calls E2EE by default since March 2026 (DAVE protocol)',
      'Text chat is not E2EE, so it can be moderated',
    ],
    web: ['Sends X-Frame-Options: DENY', 'discord.com is HSTS-preloaded', 'CSP is an allow-list'],
    bounty: ['security.txt: ✅ published'],
    incidents: [
      '2023: a third-party support agent\'s account was compromised',
      '2025: support vendor breach exposed ~70,000 government ID photos from age-check appeals',
    ],
    lesson: 'Your vendors\' security is your security. And don\'t keep ID photos you don\'t need.',
  },
  {
    id: 'reddit', name: 'Reddit', icon: '👽', sub: 'reddit.com',
    login: ['Moved staff from SMS codes to app-based codes after 2018'],
    messages: ['No evidence of E2EE for Reddit chat'],
    web: ['Homepage sent a strict nonce-based CSP (may have been a bot-check page)', 'reddit.com is HSTS-preloaded'],
    bounty: ['Runs its bug bounty on HackerOne', 'security.txt: ❓ check was blocked by bot protection'],
    incidents: [
      '2018: SMS codes intercepted → old database backup stolen',
      '2023: fake intranet page captured an employee\'s password + app code',
      'The employee reported it fast and wasn\'t punished, which kept damage small',
    ],
    lesson: 'Normal codes don\'t stop a live phishing page. Only passkeys/security keys do. And reward people who report mistakes.',
  },
  {
    id: 'linkedin', name: 'LinkedIn', icon: '💼', sub: 'linkedin.com',
    login: ['Calls the authenticator app its "preferred" 2FA method', 'Has passkey support (launch date not confirmed)'],
    messages: ['No evidence of E2EE for LinkedIn messages'],
    web: ['CSP is an allow-list', 'Won $500K and a permanent scraping ban against hiQ (2022)'],
    bounty: ['Runs its bug bounty on HackerOne', 'security.txt: ✅ published'],
    incidents: [
      '2012: passwords stored as unsalted SHA-1 (a fast hash)',
      'First thought to be 6.5M. In 2016, ~117M email/password pairs were sold',
      '2024: €310M fine for ad profiling without a valid legal basis',
    ],
    lesson: 'Use a slow, salted password hash like Argon2id or bcrypt. Old breaches come back years later.',
  },
  {
    id: 'snapchat', name: 'Snapchat', icon: '👻', sub: 'snapchat.com and app',
    login: ['SMS and authenticator-app 2FA'],
    messages: ['Snaps (photos/videos) E2EE since 2019', 'Text chats are not E2EE; current scope unclear'],
    web: ['CSP is an allow-list', 'snapchat.com is no longer on the HSTS preload list'],
    bounty: ['Runs its bug bounty on HackerOne (minimum reward $250)', 'security.txt: ✅ published'],
    incidents: [
      '2014: "Find Friends" had no rate limit. 4.6M usernames + phone numbers leaked',
      'Researchers had warned Snapchat four months earlier',
    ],
    lesson: 'Rate-limit every lookup feature, and act fast when someone reports a bug.',
  },
];

const BREACHES = [
  { year: 2012, who: 'LinkedIn', type: 'passwords', title: 'Unsalted SHA-1 passwords', what: 'Passwords were stored with a fast hash and no random salt.', impact: '~117M email/password pairs sold in 2016.', lesson: 'Use a slow, salted hash (Argon2id / bcrypt).' },
  { year: 2014, who: 'Snapchat', type: 'lookups', title: '"Find Friends" leak', what: 'A lookup feature had no rate limit, and a warning from four months earlier was ignored.', impact: '4.6M usernames and phone numbers.', lesson: 'Rate-limit lookups and act on bug reports quickly.' },
  { year: 2018, who: 'Facebook', type: 'bugs', title: '"View As" token theft', what: 'A chain of three bugs in a "see your profile as someone else" feature leaked login tokens.', impact: '~30M tokens stolen, ~90M accounts logged out.', lesson: '"Act as another user" features are high-risk. Tokens must be revocable.' },
  { year: 2018, who: 'Twitter', type: 'passwords', title: 'Passwords written to a log', what: 'A bug logged passwords before hashing them.', impact: 'All 330M+ users told to change passwords.', lesson: 'Never log secrets.' },
  { year: 2018, who: 'Reddit', type: 'phishing', title: 'SMS codes intercepted', what: 'Attackers intercepted employees\' SMS login codes.', impact: 'An old database backup was stolen.', lesson: 'SMS is the weakest second factor.' },
  { year: 2019, who: 'Facebook', type: 'lookups', title: '533M phone numbers scraped', what: 'Attackers abused the contact importer to match phone numbers to profiles (2018–19).', impact: '533M users posted online in 2021; €265M fine.', lesson: 'Rate-limit and monitor lookup features.' },
  { year: 2019, who: 'Facebook', type: 'passwords', title: 'Plain-text passwords in internal logs', what: 'Internal apps had logged passwords in plain text since ~2012.', impact: 'Hundreds of millions of users; €91M fine in 2024.', lesson: 'Scrub logs and report breaches properly.' },
  { year: 2020, who: 'Twitter', type: 'phishing', title: 'Celebrity account hijack', what: 'Phone scammers posing as IT got credentials from 4 employees, then used internal admin tools.', impact: 'Celebrity accounts hijacked, ~$118K stolen.', lesson: 'Phishing-resistant MFA and least-privilege admin tools.' },
  { year: 2022, who: 'Twitter', type: 'lookups', title: 'Email/phone → account API bug', what: 'An endpoint revealed which account owned an email or phone number.', impact: '5.4M accounts collected, even though a bug hunter reported it.', lesson: 'Never confirm whether an account exists.' },
  { year: 2022, who: 'TikTok', type: 'bugs', title: 'One-click Android takeover', what: 'A deep-link flaw (CVE-2022-28799) found by Microsoft.', impact: 'Could hijack an account with one click.', lesson: 'Treat links passed into your app as hostile.' },
  { year: 2023, who: 'Reddit', type: 'phishing', title: 'Fake intranet page', what: 'A fake login page captured an employee\'s password plus app code.', impact: 'Source code and internal docs exposed.', lesson: 'Only passkeys / security keys stop live phishing.' },
  { year: 2023, who: 'Discord', type: 'vendors', title: 'Support agent compromised', what: 'An outsourced support agent\'s account was taken over.', impact: 'Their support-ticket queue was exposed.', lesson: 'Limit what vendors can see.' },
  { year: 2024, who: 'TikTok', type: 'bugs', title: 'DM zero-day', what: 'Just opening a direct message could hijack an account.', impact: 'CNN\'s account was taken over.', lesson: 'Treat any user content as hostile.' },
  { year: 2025, who: 'Discord', type: 'vendors', title: 'Support vendor breach', what: 'Came through outsourced customer support.', impact: '~70,000 government ID photos exposed.', lesson: 'Vendor risk is your risk. Don\'t keep IDs.' },
  { year: 2026, who: 'Instagram', type: 'lookups', title: 'Password-reset email wave', what: 'Meta "fixed an issue that allowed an external party to request password reset emails", but denied any breach.', impact: 'Waves of unwanted reset emails.', lesson: 'Rate-limit and monitor reset flows.' },
];

const BREACH_TYPES = {
  all: 'All',
  passwords: '🔑 Password storage',
  lookups: '🔍 Lookups & scraping',
  phishing: '🎣 Phishing staff',
  vendors: '🤝 Vendors',
  bugs: '🐛 App bugs',
};

const PATTERNS = [
  { title: '🔍 "Does this account exist?"', text: 'Snapchat 2014, Facebook 2018–19, Twitter 2022 and Instagram 2026 were all hit through features that answered that question. Use one generic message and rate-limit every lookup.' },
  { title: '🎣 Codes don\'t stop phishing', text: 'Reddit switched from SMS to app codes after 2018 and was still phished in 2023, because a fake page can pass the code on. Passkeys are locked to the real website, so they can\'t be phished.' },
  { title: '🩹 Fixing ≠ undoing', text: 'Twitter paid a bug bounty for its lookup flaw, but data scraped before the fix was still sold. Keep logs so you can tell whether a bug was already used.' },
];

const E2EE = [
  { name: 'WhatsApp', status: 'yes', label: 'Yes', detail: 'Default for all messages since 2016 (Signal Protocol), with key transparency.' },
  { name: 'Messenger', status: 'yes', label: 'Yes', detail: 'Default for personal chats, rolled out from Dec 2023.' },
  { name: 'Discord', status: 'part', label: 'Calls only', detail: 'All voice/video calls since March 2026 (DAVE). Text is not encrypted, so it can be moderated.' },
  { name: 'Snapchat', status: 'part', label: 'Snaps only', detail: 'Photos/videos E2EE since 2019; text chats are not. Current scope unclear.' },
  { name: 'Google Messages', status: 'part', label: 'Mostly', detail: 'Android-to-Android yes; iPhone-to-Android RCS in beta since May 2026.' },
  { name: 'X Chat', status: 'part', label: 'Weak', detail: 'Keys stored on X\'s servers behind a 4-digit PIN, no forward secrecy.' },
  { name: 'Instagram DMs', status: 'no', label: 'Removed', detail: 'Opt-in E2EE was removed on 8 May 2026, reportedly over low uptake.' },
  { name: 'TikTok DMs', status: 'no', label: 'No', detail: 'Refused E2EE in March 2026, citing child safety. Staff can access DMs.' },
  { name: 'Reddit / LinkedIn / YouTube', status: 'no', label: 'No', detail: 'No evidence of E2EE messaging found.' },
];

const CHECKLIST = [
  { group: '🔐 Accounts & login', items: [
    ['Hash passwords with Argon2id (or bcrypt cost ≥ 10). Never MD5, SHA-1 or plain SHA-256', 'OWASP Password Storage Cheat Sheet'],
    ['Minimum 15 characters for password-only accounts (8 with 2FA), allow 64+ and pasting, no symbol rules', 'NIST SP 800-63B (2025)'],
    ['Reject common and breached passwords at sign-up', 'NIST'],
    ['Rate-limit login attempts per account and per IP (return HTTP 429)', 'OWASP Credential Stuffing Cheat Sheet'],
    ['Offer app-based 2FA and passkeys; require them for admins', 'Lesson from Twitter 2020 & Reddit 2023'],
    ['Show active sessions, send new-login alerts, offer "log out everywhere"', 'Meta Security Checkup'],
    ['Make account recovery as hard to abuse as login', 'Instagram recovery abuse'],
  ]},
  { group: '🔍 Never leak what exists', items: [
    ['Same message for login / sign-up / reset whether or not the account exists', 'Twitter 2022, Facebook 533M'],
    ['Rate-limit every lookup, search and reset endpoint; add Turnstile to sign-up forms', 'Snapchat 2014'],
  ]},
  { group: '🌐 Web app basics', items: [
    ['HTTPS only (free Let\'s Encrypt certificate) and redirect http → https', 'Firesheep 2010'],
    ['Use a framework that escapes output automatically; never build HTML from strings', 'Meta XHP, React'],
    ['Use your framework\'s built-in CSRF protection', 'OWASP CSRF Cheat Sheet'],
    ['Cookies: Secure; HttpOnly; SameSite=Lax', 'Chrome SameSite default, 2020'],
    ['Add security headers; start CSP in Report-Only mode, then enforce', 'web.dev strict CSP'],
    ['Commit a lockfile and turn on Dependabot or Renovate', 'OWASP Top 10:2025 #3'],
    ['Scan your code with SafeScan before publishing', 'Your own tool!'],
  ]},
  { group: '🗄️ Data & secrets', items: [
    ['Collect only the data you need; never store ID documents', 'Discord 2025'],
    ['Never log passwords, tokens or full request bodies', 'Twitter 2018, Facebook 2019'],
    ['Keep keys in environment variables; add .env to .gitignore', 'OWASP'],
    ['Publish a short, plain-language privacy notice', 'LinkedIn & TikTok fines'],
  ]},
  { group: '📣 Disclosure & response', items: [
    ['Publish /.well-known/security.txt with Contact + Expires, and renew it', 'RFC 9116 (X\'s expired in 2024)'],
    ['Thank bug reporters and fix reported bugs quickly', 'Snapchat ignored a warning'],
    ['Log failed logins and sign-ups; watch for spikes', 'Meta Sigma'],
    ['Write a one-paragraph incident plan: who to notify, how to reset sessions', 'Facebook €16M for not notifying'],
  ]},
];

const QUIZ = [
  { q: 'When two-step login was optional, about how many Twitter accounts used it (2020)?', a: ['About 50%', 'About 23%', 'About 2.3%', 'About 80%'], c: 2, why: 'Only 2.3%. That\'s why Google turning it on by default (−50% takeovers) worked so much better.' },
  { q: 'How did LinkedIn store passwords before its 2012 breach?', a: ['Argon2id', 'Unsalted SHA-1', 'Plain text', 'bcrypt'], c: 1, why: 'Unsalted SHA-1 is fast to crack. About 117M passwords were sold in 2016.' },
  { q: 'Which login error message is the safest?', a: ['"User not found"', '"Wrong password"', '"Email or password is incorrect"', '"That email is already registered"'], c: 2, why: 'One generic message means attackers can\'t test which accounts exist, the mistake behind Twitter 2022 and Facebook 533M.' },
  { q: 'Why was Meta fined €91M in 2024?', a: ['Selling ads', 'Storing passwords in plain text in internal systems', 'A DDoS attack', 'Fake accounts'], c: 1, why: 'Passwords sat readable in internal logs since ~2012. €16M of the fine was for not notifying and documenting it properly.' },
  { q: 'Which file tells security researchers how to report a bug to you?', a: ['robots.txt', 'security.txt', 'sitemap.xml', '.env'], c: 1, why: 'security.txt (RFC 9116) lives at /.well-known/security.txt. X\'s expired on 1 Jan 2024.' },
  { q: 'Which login method can\'t be stolen by a fake look-alike website?', a: ['SMS code', 'Authenticator app code', 'Passkey / security key', 'Security question'], c: 2, why: 'Passkeys are locked to the real website address. Reddit was phished in 2023 even with app codes.' },
  { q: 'What share of real-world CSPs could be bypassed in Google\'s 2016 study?', a: ['9%', '50%', '94.72%', '100%'], c: 2, why: 'Most relied on "trusted domain" lists. Strict nonce-based CSPs (like YouTube\'s) fix this.' },
];

/* ------------------------------ HELPERS ------------------------------ */

const $ = (id) => document.getElementById(id);
function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text; // textContent: never treated as HTML
  return n;
}
function list(items) {
  const ul = el('ul');
  items.forEach((t) => ul.append(el('li', '', t)));
  return ul;
}

/* ------------------------------ RENDER ------------------------------ */

function renderStats() {
  const box = $('stats');
  STATS.forEach((s) => {
    const d = el('div', 'stat');
    d.append(el('div', 'num', s.num), el('p', '', s.text));
    box.append(d);
  });
}

function renderPlatformPills() {
  const box = $('platform-pills');
  PLATFORMS.forEach((p, i) => {
    const b = el('button', 'pill' + (i === 0 ? ' active' : ''), `${p.icon} ${p.name}`);
    b.type = 'button';
    b.setAttribute('role', 'tab');
    b.setAttribute('aria-selected', String(i === 0));
    b.addEventListener('click', () => {
      box.querySelectorAll('.pill').forEach((x) => { x.classList.remove('active'); x.setAttribute('aria-selected', 'false'); });
      b.classList.add('active');
      b.setAttribute('aria-selected', 'true');
      showPlatform(p);
    });
    box.append(b);
  });
  showPlatform(PLATFORMS[0]);
}

function showPlatform(p) {
  const card = $('platform-card');
  card.replaceChildren();
  const head = el('div', 'platform-head');
  const titles = el('div');
  titles.append(el('h3', '', p.name), el('p', '', p.sub));
  head.append(el('div', 'platform-icon', p.icon), titles);

  const facets = el('div', 'facets');
  [
    ['🔐 Logins & accounts', p.login],
    ['💬 Messages & encryption', p.messages],
    ['🧱 Website defences', p.web],
    ['🐞 Bug bounty & disclosure', p.bounty],
    ['💥 Incidents & fines', p.incidents],
  ].forEach(([title, items]) => {
    const f = el('div', 'facet');
    f.append(el('h4', '', title), list(items));
    facets.append(f);
  });

  const lesson = el('p', 'lesson');
  lesson.append(el('strong', '', 'Lesson for your site: '), document.createTextNode(p.lesson));
  card.append(head, facets, lesson);
}

function renderBreaches() {
  const filters = $('breach-filters');
  let current = 'all';
  Object.entries(BREACH_TYPES).forEach(([key, label]) => {
    const b = el('button', 'pill' + (key === 'all' ? ' active' : ''), label);
    b.type = 'button';
    b.addEventListener('click', () => {
      current = key;
      filters.querySelectorAll('.pill').forEach((x) => x.classList.toggle('active', x === b));
      drawTimeline(current);
    });
    filters.append(b);
  });
  drawTimeline(current);
}

function drawTimeline(type) {
  const box = $('timeline');
  box.replaceChildren();
  BREACHES.filter((b) => type === 'all' || b.type === type).forEach((b) => {
    const e = el('div', 'event');
    const top = el('div', 'event-top');
    top.append(el('span', 'event-year', String(b.year)), el('h3', '', `${b.who}: ${b.title}`), el('span', 'tag', BREACH_TYPES[b.type]));
    const what = el('p', 'what', '❓ ' + b.what);
    const impact = el('p', 'impact', '📉 ' + b.impact);
    const lesson = el('p', 'ev-lesson', '✅ ' + b.lesson);
    e.append(top, what, impact, lesson);
    box.append(e);
  });
}

function renderPatterns() {
  const box = $('patterns');
  PATTERNS.forEach((p) => {
    const d = el('div');
    d.append(el('h3', '', p.title), el('p', '', p.text));
    box.append(d);
  });
}

function renderE2EE() {
  const body = $('e2ee-body');
  E2EE.forEach((r) => {
    const tr = el('tr');
    const st = el('td');
    st.append(el('span', `status ${r.status}`, r.label));
    tr.append(el('td', '', r.name), st, el('td', '', r.detail));
    body.append(tr);
  });
}

/* ----- Checklist with saved progress (localStorage, harmless data only) ----- */
const STORE_KEY = 'security-lessons-checklist-v1';
function loadChecks() {
  try {
    const v = JSON.parse(localStorage.getItem(STORE_KEY) || '[]');
    return new Set(Array.isArray(v) ? v.filter((x) => typeof x === 'string') : []);
  } catch { return new Set(); }
}
function saveChecks(set) {
  try { localStorage.setItem(STORE_KEY, JSON.stringify([...set])); } catch { /* private mode: ignore */ }
}

function renderChecklist() {
  const done = loadChecks();
  const box = $('checklist-groups');
  box.replaceChildren();
  let total = 0;
  CHECKLIST.forEach((g, gi) => {
    const group = el('div', 'group');
    group.append(el('h3', '', g.group));
    g.items.forEach(([text, source], ii) => {
      total++;
      const id = `c${gi}-${ii}`;
      const label = el('label', 'check' + (done.has(id) ? ' done' : ''));
      const box2 = el('input');
      box2.type = 'checkbox';
      box2.checked = done.has(id);
      box2.addEventListener('change', () => {
        if (box2.checked) done.add(id); else done.delete(id);
        label.classList.toggle('done', box2.checked);
        saveChecks(done);
        updateProgress(done.size, total);
      });
      const span = el('span', '', text);
      span.append(el('small', '', 'Source / lesson: ' + source));
      label.append(box2, span);
      group.append(label);
    });
    box.append(group);
  });
  updateProgress([...done].length, total);
  $('reset-checklist').onclick = () => { saveChecks(new Set()); renderChecklist(); };
}

function updateProgress(n, total) {
  const pct = Math.round((n / total) * 100);
  $('check-bar').style.width = pct + '%';
  $('check-progress').textContent = n === total
    ? `🎉 All ${total} done. Your site follows the same habits as the big platforms!`
    : `${n} of ${total} done (${pct}%). Your ticks are saved in this browser.`;
}

/* ----- Quiz ----- */
function renderQuiz() {
  const box = $('quiz-box');
  let answered = 0;
  let right = 0;
  QUIZ.forEach((item, qi) => {
    const q = el('div', 'q');
    q.append(el('h3', '', `${qi + 1}. ${item.q}`));
    const answers = el('div', 'answers');
    const explain = el('p', 'explain');
    explain.hidden = true;
    item.a.forEach((text, ai) => {
      const b = el('button', 'answer', text);
      b.type = 'button';
      b.addEventListener('click', () => {
        answers.querySelectorAll('.answer').forEach((x, xi) => {
          x.disabled = true;
          if (xi === item.c) x.classList.add('right');
        });
        if (ai !== item.c) b.classList.add('wrong'); else right++;
        answered++;
        explain.textContent = (ai === item.c ? '✅ Correct! ' : '❌ Not quite. ') + item.why;
        explain.hidden = false;
        $('quiz-score').textContent = answered === QUIZ.length
          ? `You scored ${right} / ${QUIZ.length}${right === QUIZ.length ? ' 🏆 Perfect!' : ''}`
          : `Score so far: ${right} / ${answered}`;
      });
      answers.append(b);
    });
    q.append(answers, explain);
    box.append(q);
  });
}

/* ----- Copy headers button ----- */
function setupCopy() {
  const btn = $('copy-headers');
  btn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($('headers-code').textContent);
      btn.textContent = 'Copied!';
    } catch {
      btn.textContent = 'Select & copy manually';
    }
    setTimeout(() => { btn.textContent = 'Copy'; }, 1800);
  });
}

/* ------------------------------ START ------------------------------ */
renderStats();
renderPlatformPills();
renderBreaches();
renderPatterns();
renderE2EE();
renderChecklist();
renderQuiz();
setupCopy();
