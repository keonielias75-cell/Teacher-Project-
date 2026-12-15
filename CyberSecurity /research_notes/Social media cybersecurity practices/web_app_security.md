# Web Application Security Engineering at Major Social Media / Large Websites (Meta, Google/YouTube, X/Twitter, TikTok, Discord, Reddit, LinkedIn, Snapchat) — and What a Small Site Can Copy

Notes as of 2026-12-08. Older facts are dated inline. "Observed" header data comes from my own `curl` requests to each homepage on 2026-12-08, using a desktop Chrome User-Agent and logged out. Headers can vary by page, by region, by A/B test and between logged-in and logged-out users, so treat them as a snapshot. Students can check any site the same way: `curl -sI https://site`, the browser DevTools Network tab, [MDN HTTP Observatory](https://developer.mozilla.org/en-US/observatory) or securityheaders.com.

---

## 1. Content-Security-Policy and other security headers: what these sites actually deploy

### Takeaway
All eight companies send a CSP and HSTS on their main web page, but the CSPs differ in strength. Google and YouTube use Google's own recommended design: a nonce-based policy with `'strict-dynamic'`, plus Trusted Types on YouTube. Reddit's logged-out homepage has a very strict nonce-only policy. Meta, X, Discord, LinkedIn, Snapchat and TikTok mostly use large host allowlists, which Google's research shows are often bypassable. Many of them also include nonces or `'unsafe-inline'`.

### Cited Findings
**The research behind modern CSP**
- In the 2016 ACM CCS paper "CSP Is Dead, Long Live CSP!", Weichselbaum, Spagnuolo, Lekies and Janc (Google) studied 26,011 unique CSPs drawn from about 100 billion pages and 1,680,867 hosts. They found 94.72% were trivially bypassable, and 14 of the 15 domains most often allowlisted for scripts hosted unsafe endpoints. They proposed nonces and hashes in place of URL allowlists, and introduced `'strict-dynamic'`. — [Google Research, pub45542](https://research.google/pubs/pub45542/); [PDF](https://research.google.com/pubs/archive/45542.pdf)
- Google's current recommended "strict CSP" (web.dev, by Lukas Weichselbaum). Nonce version: `script-src 'nonce-{RANDOM}' 'strict-dynamic'; object-src 'none'; base-uri 'none';`. Hash version: `script-src 'sha256-{HASH}' 'strict-dynamic'; object-src 'none'; base-uri 'none';`. The nonce must be new for every response and come from a cryptographically strong random source (128+ bits, base64). web.dev says allowlist policies "can be bypassed by attackers". — [web.dev: Mitigate XSS with a strict CSP](https://web.dev/articles/strict-csp)
- web.dev's rollout steps: add nonces or hashes to scripts; move inline event handlers and `javascript:` URLs into JS listeners; replace `eval()` used for JSON with `JSON.parse()`; ship the policy first as `Content-Security-Policy-Report-Only`; review the violation reports; then enforce. It recommends checking the policy with CSP Evaluator or Lighthouse. — [web.dev](https://web.dev/articles/strict-csp)
- Twitter was an early CSP adopter. In March 2011 it deployed CSP on mobile.twitter.com for Firefox 4 users. That meant removing all inline JavaScript and allowlisting external assets. — [eWeek, Mar 22 2011](https://www.eweek.com/security/twitter-implements-mozilla-s-anti-xss-tool-for-firefox-4-users/); [Twitter blog 2011](https://blog.twitter.com/2011/improving-browser-security-csp). A 2013 Twitter post said CSP was not yet on the main twitter.com because of inline JavaScript. — [Twitter blog 2013](https://blog.twitter.com/2013/csp-rescue-leveraging-browser-security) (as summarized in search results; I did not read the full post)

**Observed headers (my curl, 2026-12-08, logged-out homepages; long CSPs abbreviated)**

| Site | CSP highlights | HSTS | Framing | Other |
|---|---|---|---|---|
| www.google.com | **Report-Only** CSP: `object-src 'none'; base-uri 'self'; script-src 'nonce-…' 'strict-dynamic' 'report-sample' 'unsafe-eval' 'unsafe-inline' https: http:` reporting to csp.withgoogle.com | `max-age=31536000` | `X-Frame-Options: SAMEORIGIN` | `COOP: same-origin-allow-popups`; `Permissions-Policy: unload=()`; cookies marked `__Secure-`, `Secure`, `HttpOnly`, `SameSite=strict/lax` |
| www.youtube.com | **Enforced** strict nonce CSP: `base-uri 'self'; object-src 'none'; script-src 'nonce-…' 'strict-dynamic' … 'unsafe-eval'`. **Plus `require-trusted-types-for 'script'`** (Trusted Types enforced). Also a second allowlist CSP and a report-only img-src policy | `max-age=31536000` | `SAMEORIGIN` | `COOP: same-origin-allow-popups`; `X-Content-Type-Options: nosniff`; cookies `Secure; HttpOnly; SameSite=none; Partitioned` |
| www.facebook.com | Large allowlist CSP (`*.facebook.com *.fbcdn.net …`) plus a nonce, `'wasm-unsafe-eval'`, `upgrade-insecure-requests`, `object-src` allowlisted | `max-age=15552000; preload` | `X-Frame-Options: DENY` | `COOP: same-origin-allow-popups`; `nosniff` |
| x.com | `default-src 'self'`; `script-src` nonce + `'unsafe-inline'` + long allowlist (twimg, Stripe, PayPal, Intercom…); `script-src-attr 'none'`; `object-src 'none'`; `base-uri 'self'`; `frame-ancestors 'self' https://x.com https://twitter.com`; `upgrade-insecure-requests` | `max-age=631138519; includeSubdomains` (~20 years) | `SAMEORIGIN` + `frame-ancestors` | `Referrer-Policy: strict-origin-when-cross-origin`; `COOP: same-origin-allow-popups`; `CORP: same-origin`; Cloudflare `__cf_bm` cookie |
| www.tiktok.com | `default-src 'self' 'unsafe-eval' 'unsafe-inline' blob: data: …`, `upgrade-insecure-requests`, report-uri/report-to monitoring | `max-age=31536000; includeSubdomains` | `SAMEORIGIN` | `Referrer-Policy: strict-origin-when-cross-origin`; `nosniff`; `tt_csrf_token` cookie `samesite=lax; secure; httponly` |
| discord.com | `default-src 'self'; script-src 'self' 'unsafe-inline' 'nonce-…'` + allowlist (GTM, reCAPTCHA, hCaptcha…) | `max-age=31536000; includeSubDomains; preload` | `X-Frame-Options: DENY` | `Permissions-Policy: interest-cohort=()` (FLoC opt-out); `nosniff`; cookies `Secure; HttpOnly; SameSite=Lax` |
| www.reddit.com | `default-src 'none'; script-src 'nonce-…'; style-src 'unsafe-inline'; img-src https://www.redditstatic.com; form-action 'self'` (very strict on the response I received) | `max-age=31536000; includeSubdomains` | `SAMEORIGIN` | `nosniff` |
| www.linkedin.com | `default-src 'none'` + per-directive allowlists (connect-src etc.) | `max-age=31536000` | `SAMEORIGIN` | `COOP: same-origin-allow-popups`; `CORP: same-origin`; `Referrer-Policy: strict-origin-when-cross-origin`; cookies `Secure; SameSite=None`, some `HttpOnly` |
| www.snapchat.com | `default-src 'self'; script-src 'wasm-unsafe-eval' 'unsafe-inline' 'self'` + allowlist | `max-age=31536000; includeSubDomains` | `SAMEORIGIN` | `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`; `Referrer-Policy: strict-origin-when-cross-origin` |

Source for the whole table: my own `curl -D -` requests on 2026-12-08. Methodology note: Facebook returned HTTP 400 to curl but still sent its security headers. Reddit's strict policy may have come from a bot or interstitial page rather than the full app, so it should be re-checked in a browser.

**HSTS preload status** (queried from the [hstspreload.org API](https://hstspreload.org/) on 2026-12-08)
- **Preloaded:** youtube.com, facebook.com, twitter.com, discord.com and reddit.com.
- **"removed":** tiktok.com and snapchat.com.
- **"unknown":** google.com, x.com and linkedin.com.
- Caveat: the API only tracks domains submitted through the hstspreload.org form. Google's own properties are hardcoded in Chromium's preload list in other ways, so "unknown" for google.com does not prove Google is unprotected. — [hstspreload.org API](https://hstspreload.org/api/v2/status?domain=google.com)

**Tools**
- The MDN HTTP Observatory launched on MDN on July 2, 2024. The older Mozilla Observatory, which also tested TLS, SSH and third parties, was sunset in October 2024. The Observatory checks:
  - CSP, including `frame-ancestors`, which can satisfy the X-Frame-Options test
  - HSTS
  - X-Content-Type-Options
  - CORP
  - Referrer-Policy
  - correct HTTP→HTTPS redirect order

  It dropped the X-XSS-Protection test. Its suggested API baseline is `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `Strict-Transport-Security: max-age=63072000` and `X-Content-Type-Options: nosniff`. — [MDN Observatory FAQ](https://developer.mozilla.org/en-US/observatory/docs/faq)

### Inferences
- The biggest sites carry the most third-party code (ads, payments, captchas, analytics). That is probably why Meta, X, Discord, LinkedIn and Snapchat still rely on long allowlists and often `'unsafe-inline'`. Google's research suggests such policies are weaker than they look. Where a nonce and `'unsafe-inline'` appear together, modern browsers ignore `'unsafe-inline'` (a nonce or hash disables it), so the `'unsafe-inline'` is a fallback for old browsers. This comes from the CSP spec and is not something I verified in this session.
- Google runs CSP in report-only mode on its search homepage but enforces it on YouTube. Even Google stages its rollouts with report-only and telemetry (csp.withgoogle.com reporting endpoints), which is the same process web.dev recommends.
- Every site sends COOP and/or anti-framing headers, which suggests clickjacking and cross-window attacks are considered a baseline.

### Gaps
- I did not fetch logged-in pages, where CSPs are usually stricter or different.
- I did not run securityheaders.com or the MDN Observatory for letter grades. Students can run them live.
- I could not read the full text of Twitter's 2011 and 2013 CSP blog posts. The 2013 claim relies on a search summary.

---

## 2. HTTPS everywhere and HSTS: history

### Takeaway
The 2010 Firesheep tool showed that anyone on public Wi-Fi could hijack Facebook and Twitter sessions. Twitter then made HTTPS the default between August 2011 and February 2012, and Facebook finished moving all users to HTTPS by July/August 2013. Today every site studied sends HSTS, and several are on the browser preload list.

### Cited Findings
- Firesheep, a free Firefox extension released in 2010, showed how easily session cookies could be captured on open Wi-Fi. This was a major driver of HTTPS-by-default. — [Dark Reading](https://www.darkreading.com/risk/facebook-adopts-secure-web-pages-by-default); [eWeek](https://www.eweek.com/security/twitter-enables-https-for-all-users/)
- Twitter's timeline:
  - **March 2011:** added an opt-in "Always use HTTPS" setting. — [Dark Reading](https://www.darkreading.com/risk/twitter-offers-users-a-default-ssl-setting)
  - **August 2011:** began turning on HTTPS by default. — [TechCrunch, Aug 23 2011](https://techcrunch.com/2011/08/23/twitter-secure/amp/)
  - **February 2012:** HTTPS enabled for all users. — [eWeek](https://www.eweek.com/security/twitter-enables-https-for-all-users/); [iTnews](https://www.itnews.com.au/news/twitter-now-https-by-default-290370)
- Facebook's timeline:
  - **2011:** HTTPS became an opt-in option. About 35% of users had turned it on by Q3 2012.
  - **November 2012:** default HTTPS began rolling out in North America.
  - **July 31, 2013:** Facebook said all users were on HTTPS. — [Facebook Engineering, "Secure browsing by default", 2013-07-31](https://engineering.fb.com/2013/07/31/security/secure-browsing-by-default/); [eWeek](https://www.eweek.com/security/facebook-enables-https-by-default-for-north-america/); [Infosecurity Magazine](https://www.infosecurity-magazine.com/news/facebook-switches-on-secure-browsing-for-all-users/)
- In my 2026-12-08 snapshot, every site sent HSTS. Facebook's header includes `preload`; Discord's includes `includeSubDomains; preload`; X's max-age is about 20 years. — my curl (see the table in section 1)
- Several of the TikTok and Snapchat pages sent `upgrade-insecure-requests` in their CSP. TikTok and Snapchat show as "removed" from the preload list. — my curl; [hstspreload.org API](https://hstspreload.org/)

### Inferences
- The sequence ran: a public demonstration tool (Firesheep), then opt-in HTTPS, then HTTPS by default, then HSTS and preload. Large sites moved slowly because of performance worries and mixed content. A small site today has none of those obstacles: free certificates and HSTS take minutes to set up.

### Gaps
- I did not find primary Google or Gmail HTTPS-by-default dates in this session. Gmail's 2010 default HTTPS is widely reported but was not verified here.
- I did not verify why TikTok and Snapchat were removed from the preload list. Removal often happens because a site stops sending the `preload` directive.

---

## 3. XSS defenses: secure-by-default frameworks

### Takeaway
Both Meta and Google treat XSS as a framework problem, not a developer-discipline problem. The approach is to make the safe path the default by auto-escaping templates (XHP, React, Closure-style templates), use typed "safe values" in place of raw strings, and have the browser enforce the rule with Trusted Types and strict CSP.

### Cited Findings
- **Meta: XHP and Hack.** Facebook introduced XHP in February 2010 as a PHP extension partly meant to "help you avoid cross-site scripting attacks". — [Facebook Engineering, 2010-02-09](https://engineering.fb.com/2010/02/09/developer-tools/xhp-a-new-way-to-write-php/)
  - In XHP, "all variables are automatically escaped in a context-appropriate way", and any bypass (for example, for raw Markdown output) has to be explicit. — [HHVM XHP docs](https://docs.hhvm.com/hack/XHP/introduction)
  - When Facebook converted its codebase in 2009, auto-escaping meant HTML strings could not be passed as children. Facebook added an explicit raw-HTML wrapper for trusted legacy HTML. — [xhp-lib blog, 2014](https://hhvm.github.io/xhp-lib/2014/05/30/converting-a-project-to-xhp.html)
  - The xhp-lib repository was archived in April 2024. — [GitHub hhvm/xhp-lib](https://github.com/hhvm/xhp-lib)
- **Meta's XHP-JS post** describes the move from XHP toward React components (React's JSX was inspired by XHP). — [Facebook Engineering: XHP-JS](https://engineering.fb.com/open-source/announcing-xhp-js-building-efficient-user-interface-components-with-hack-react-and-xhp/)
- **Google: DOM XSS and Trusted Types.** Google's July 22, 2020 security blog post "Towards native security defenses for the web ecosystem" introduced Trusted Types together with nonce-based CSP as a principled way to separate data from code. — [Google Security Blog, 2020-07](https://security.googleblog.com/2020/07/towards-native-security-defenses-for.html) (I could not load the full text; details below come from secondary summaries)
  - According to summaries of that post, DOM XSS is the most common XSS variant at Google, and about 70% of Google VRP payouts were for XSS, mostly DOM XSS. — [search summaries of the 2020 post / InfoQ](https://www.infoq.com/news/2019/03/trusted-types-dom-xss) (secondary)
  - Secondary coverage says Google has deployed Trusted Types internally since 2019, and migrated apps such as Google Photos and Contacts have had no reported DOM XSS since then. — [The Daily Swig (PortSwigger)](https://portswigger.net/daily-swig/google-checks-rise-of-dom-xss-with-trusted-types) (the URL now redirects to PortSwigger's homepage, so I could not re-verify it)
- **How Trusted Types works.** Dangerous DOM "sinks" such as `innerHTML` only accept typed objects like `TrustedHTML`, which can only be created by approved policies. The header `Content-Security-Policy: require-trusted-types-for 'script'` enforces this. — [Chrome for Developers: Trusted Types](https://developer.chrome.com/docs/modern-web-guidance/guides/security/trusted-types.md.txt); [W3C Trusted Types draft 2024](https://www.w3.org/TR/2024/WD-trusted-types-20240718/)
- **YouTube enforces Trusted Types** in production: it sends `require-trusted-types-for 'script'`. — my curl, 2026-12-08
- **Google's research and libraries.**
  - The paper "If It's Not Secure, It Should Not Compile" describes replacing risky DOM APIs with secure wrapper APIs that use type contracts. — [Google Research pub49950](https://research.google/pubs/pub49950/)
  - The `safevalues` npm library provides "safe-by-construction" Trusted Types values. — [npm safevalues](https://npmjs.com/package/safevalues)
  - Google's "Secure by Design" web framework blueprint lists "Safe Coding" (making secure code the default, plus guardrails against regressions) as a core component. — [Google Bug Hunters blog](https://bughunters.google.com/blog/6644316274294784/secure-by-design-google-s-blueprint-for-a-high-assurance-web-framework) (I could not load the full body)
- **W3C guidance** on protecting web apps from XSS (2025). — [W3C blog 2025](https://www.w3.org/blog/2025/how-to-protect-your-web-applications-from-xss) (title only, not read)

### Inferences
- The common pattern is "make the dangerous thing hard to type": auto-escaping by default, explicit and greppable escape hatches (XHP's raw wrapper, React's deliberately named `dangerouslySetInnerHTML`), and browser enforcement as a backstop. A small site gets most of this benefit for free by using a modern templating or component framework and never building HTML strings by hand.

### Gaps
- I could not access the full Google 2020 blog post or the Bug Hunters Secure-by-Design post. The 70% VRP figure and the "zero DOM XSS" claim come from secondary sources.
- I found no public primary sources on XSS frameworks at TikTok, Discord, Reddit, LinkedIn or Snapchat in this session.

---

## 4. CSRF defenses, cookie flags and clickjacking

### Takeaway
Large sites layer their CSRF defenses: anti-CSRF tokens (TikTok's `tt_csrf_token` and X's `ct0` cookies are visible), SameSite cookies (Lax by default in Chrome since 2020), `Secure`/`HttpOnly`/`__Secure-` cookie prefixes, and Fetch Metadata. Against clickjacking, every site studied sends `X-Frame-Options` DENY or SAMEORIGIN, and X also sends CSP `frame-ancestors`.

### Cited Findings
- **OWASP's CSRF recommendations:**
  - The primary defenses are synchronizer tokens for stateful apps, the HMAC-signed double-submit cookie for stateless apps, Fetch Metadata checks (`Sec-Fetch-Site`) with Origin checks as a fallback, and custom request headers for APIs.
  - SameSite "does not replace a proper CSRF defense in most deployments" and is defense in depth.
  - Use your framework's built-in CSRF protection.
  - "XSS can defeat all CSRF mitigation techniques."

  — [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- **Chrome made SameSite=Lax the default** for cookies with no SameSite attribute, and required `SameSite=None` cookies to also be `Secure`:
  - Rollout began with Chrome 80 in February 2020.
  - It was paused during COVID, and resumed on July 14, 2020.
  - It reached 100% of Chrome Stable on August 11, 2020.

  Chromium's stated rationale was that SameSite is "a reasonably robust defense against some classes of" CSRF. — [Chromium SameSite Updates](https://www.chromium.org/updates/same-site); [Chromium Blog Feb 2020](https://blog.chromium.org/2020/02/samesite-cookie-changes-in-february.html); [Mozilla Hacks Aug 2020](https://hacks.mozilla.org/2020/08/changes-to-samesite-cookie-behavior/)
- **Observed cookies (2026-12-08):**
  - Google uses `__Secure-` prefixed cookies with `Secure; SameSite=strict`, and `HttpOnly; SameSite=lax`.
  - YouTube uses `Secure; HttpOnly; SameSite=none; Partitioned` (CHIPS partitioned cookies for embeds).
  - TikTok sets `tt_csrf_token` with `samesite=lax; secure; httponly`.
  - Discord sets `Secure; HttpOnly; SameSite=Lax`.
  - X clears and sets a `ct0` CSRF-token cookie with `Secure; SameSite=Lax`.
  - LinkedIn uses `SameSite=None; Secure`, with some cookies `HttpOnly`.

  — my curl
- **Clickjacking:** Facebook and Discord send `X-Frame-Options: DENY`. Google, YouTube, X, TikTok, Reddit, LinkedIn and Snapchat send `SAMEORIGIN`. X also sends CSP `frame-ancestors 'self' https://x.com https://twitter.com`. — my curl. MDN's Observatory treats CSP `frame-ancestors` as satisfying the X-Frame-Options test. — [MDN Observatory FAQ](https://developer.mozilla.org/en-US/observatory/docs/faq)
- **Meta's Zoncolan** worked example is a CSRF and form-action hijacking bug: a user-controlled request parameter was concatenated into an `fb-form` action URL, allowing path traversal that bypassed CSRF protection. — [Facebook Engineering: Zoncolan, 2019-08-15](https://engineering.fb.com/2019/08/15/security/zoncolan/)

### Inferences
- The visible token cookies (TikTok and X) suggest these sites use double-submit or token schemes on top of SameSite, consistent with OWASP's "SameSite is defense in depth" guidance.
- `SameSite=None` on many LinkedIn and YouTube cookies reflects cross-site needs (embeds, ads, SSO). Those cookies get no SameSite protection, which is why tokens remain necessary.

### Gaps
- I did not inspect logged-in API requests, so I could not confirm the exact CSRF header names (for example, X's `x-csrf-token`). I found no primary engineering posts on CSRF design from Discord, Reddit, LinkedIn or Snapchat.

---

## 5. Secure development lifecycle: code review, static analysis, supply chain, threat modeling

### Takeaway
Meta and Google build security checks into code review. Meta's Zoncolan (for Hack) and Pysa (for Python) catch a large share of security bugs before code ships, and Google's Tricorder shows analyzer results inside code review. Google also led industry supply-chain frameworks (SLSA, 2021) and backs Sigstore signing.

### Cited Findings
- **Zoncolan (Meta, 2019):**
  - It analyzes Facebook's 100M+ lines of Hack, which change thousands of times a day, in under 30 minutes from a cold start.
  - It runs on thousands of code changes per day before they ship.
  - In 2018 it helped find more than 1,100 issues rated "significant" or higher. Of those, 46% went directly to code authors with no security engineer involved, 33% were triaged by the security on-call before landing, and 21% were found after landing when new rules ran.
  - It uses source-to-sink taint rules, and bug bounty reports informed which bug classes to target.

  — [Facebook Engineering: Zoncolan](https://engineering.fb.com/2019/08/15/security/zoncolan/)
- **Pysa (Meta, open-sourced August 7, 2020):**
  - A security-focused taint analyzer for Python, built on the Pyre type checker.
  - It found 44% of the Instagram server issues the security team found in H1 2020.

  — [Facebook Engineering: Pysa](https://engineering.fb.com/2020/08/07/security/pysa/); [Meta for Developers ELI5 Pysa, 2021](https://developers.facebook.com/blog/post/2021/04/29/eli5-pysa-security-focused-analysis-tool-python/)
- **Meta's automated tools overall:** in H1 2021, more than 50% of the security bugs Meta found were detected with help from its automated tools. Meta's static analysis engineers received the 2021 IEEE Computer Society Cybersecurity Award. — [Facebook Engineering, 2021-10-20](https://engineering.fb.com/2021/10/20/security/static-analysis-award/)
- **2025 update:** Meta uses Zoncolan and Pysa to encode anti-scraping and data-protection rules across its codebase. — [Engineering at Meta, 2025-02-18](https://engineering.fb.com/2025/02/18/security/protecting-user-data-through-source-code-analysis/)
- **Google Tricorder** (ICSE 2015):
  - A program-analysis platform that shows analyzer results during code review, when engineers are "in a change mindset".
  - Analyzer authors must keep false-positive rates low.
  - Google's CACM follow-up, "Lessons from Building Static Analysis Tools at Google", stresses that developers must feel they benefit from the tool.

  — [Google Research: Tricorder](https://research.google/pubs/tricorder-building-a-program-analysis-ecosystem/); [CACM 2018](https://cacm.acm.org/magazines/2018/4/226371-lessons-from-building-static-analysis-tools-at-google/pdf); [Software Engineering at Google, ch. 20](https://abseil.io/resources/swe-book/html/ch20.html)
- **SLSA** (Supply-chain Levels for Software Artifacts) was announced by Google on June 16, 2021, as an incrementally adoptable framework for software-artifact integrity, developed with OpenSSF. — [Google Security Blog 2021-06](https://security.googleblog.com/2021/06/introducing-slsa-end-to-end-framework.html); [Google Cloud blog](https://cloud.google.com/blog/products/application-development/google-introduces-slsa-framework)
- **Sigstore provenance:** in April 2022 Google described generating non-forgeable SLSA provenance with GitHub Actions and Sigstore. Workflow identity comes from OIDC, Fulcio issues a short-lived signing certificate, and signatures are logged in the Rekor transparency log. — [Google Security Blog 2022-04](https://security.googleblog.com/2022/04/improving-software-supply-chain.html)
- **OWASP Top 10:2025** added "Software Supply Chain Failures" at #3 (A03). — [OWASP Top 10:2025](https://top10.owasp.org/2025)

### Inferences
- The shared lesson from Meta and Google is to put findings where developers already work (diff or code review), keep false positives low, and let most issues go straight to the code author. Security teams then handle only the residue: at Meta, 46% of significant issues needed no security engineer at all.
- Bug bounty data feeds back into tooling and framework choices at both companies (Meta's bug classes, Google's VRP XSS statistics).

### Gaps
- I found no primary sources on formal threat-modeling processes at these companies in this session.
- I found no public SDLC or static-analysis engineering posts from TikTok, Discord, Reddit, LinkedIn or Snapchat in this session. They may exist but were not located.

---

## 6. Practical lessons for a small website

### Takeaway
A small site can copy most of what the giants do at almost no cost:
- use a framework that auto-escapes and has built-in CSRF protection;
- serve HTTPS only, with HSTS;
- add a short set of headers (strict nonce CSP, frame-ancestors, nosniff, Referrer-Policy);
- set cookies to `Secure; HttpOnly; SameSite=Lax`;
- keep dependencies updated and turn on automated scanning;
- use the OWASP Top 10:2025 as a checklist.

### Cited Findings
- **OWASP Top 10:2025:**
  - A01 Broken Access Control
  - A02 Security Misconfiguration
  - A03 Software Supply Chain Failures
  - A04 Cryptographic Failures
  - A05 Injection
  - A06 Insecure Design
  - A07 Authentication Failures
  - A08 Software or Data Integrity Failures
  - A09 Security Logging and Alerting Failures
  - A10 Mishandling of Exceptional Conditions

  — [OWASP Top 10:2025](https://top10.owasp.org/2025)
- **Strict CSP to copy:** `script-src 'nonce-{RANDOM}' 'strict-dynamic'; object-src 'none'; base-uri 'none';`, rolled out first as Report-Only. — [web.dev](https://web.dev/articles/strict-csp)
- **Baseline headers** suggested by MDN Observatory: `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` (for APIs), `Strict-Transport-Security: max-age=63072000` and `X-Content-Type-Options: nosniff`. Redirect HTTP to HTTPS on the same hostname before any other redirect. — [MDN Observatory FAQ](https://developer.mozilla.org/en-US/observatory/docs/faq)
- **Trusted Types** can be enabled with one header, `require-trusted-types-for 'script'`, as YouTube does. — [Chrome for Developers](https://developer.chrome.com/docs/modern-web-guidance/guides/security/trusted-types.md.txt); my curl
- **CSRF:** use the framework's built-in protection, plus SameSite and Fetch Metadata as extra layers. — [OWASP CSRF Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- **Allowlist-only CSPs** are usually bypassable (94.72% in the 2016 study), so prefer nonces or hashes. — [Google Research](https://research.google/pubs/pub45542/)

### Inferences
Suggested starter header set for a small server-rendered site. This is a synthesis of the sources above, not a single source's recommendation:
```
Strict-Transport-Security: max-age=63072000; includeSubDomains   (add "; preload" and submit to hstspreload.org once sure)
Content-Security-Policy: script-src 'nonce-RANDOM' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
Cross-Origin-Opener-Policy: same-origin
Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax; Path=/
```
- Several items in this set mirror the big sites:
  - The `Referrer-Policy` value is the one used by X, TikTok, LinkedIn and Snapchat.
  - The `Permissions-Policy` style matches Snapchat's.
  - COOP is sent by Google, Facebook, X and LinkedIn, although they use the softer `same-origin-allow-popups` to keep OAuth popups working.
- Students can use the giants as a lesson: even huge companies ship `'unsafe-inline'` and long allowlists because of legacy code and third parties. A small new site with few third-party scripts can deploy a stricter CSP than Facebook.
- Framework choice does most of the XSS work. React, Angular and Vue all auto-escape by default, following the same idea as Meta's XHP and Google's safe types. Supply-chain hygiene (lockfiles, Dependabot or Renovate, signed releases) addresses OWASP A03.

### Gaps
- I did not verify specific framework documentation (React, Django, Rails) for their auto-escaping and CSRF defaults in this session. These are well known but uncited here.
- I did not run securityheaders.com or MDN Observatory scores, so no letter grades are reported.
