# Bug Bounty Programs and Abuse/Bot/Spam Defenses at Major Social Platforms

*Research notes compiled 2026-12-08. Dates are given for older facts. The security.txt checks were run live on 2026-12-08 using `curl https://<domain>/.well-known/security.txt`.*

## Q1. How do the major platforms run vulnerability disclosure and bug bounty programs (platform, launch, payouts, notable bugs, security.txt)?

### Takeaway
Meta and Google run their own in-house programs and pay the most: Meta paid over $4M in 2025 and more than $25M in total, and Google paid $17.1M in 2025 and $81.6M since 2010. X/Twitter, TikTok, Reddit, Snapchat and LinkedIn run their programs on HackerOne. Most of these platforms publish an RFC 9116 security.txt file. TikTok and Reddit did not serve one in a test on 2026-12-08, and X's file is expired.

### Cited Findings
**Meta (in-house, bugbounty.meta.com)**
- In 2025 Meta paid more than $4 million in bounties. It received about 13,000 submissions and paid on almost 800 valid reports. Lifetime payouts are over $25 million, to researchers in 88 countries. The 2025 post marked the program's 15th anniversary. — [Meta Bug Bounty, "15th anniversary" (Nov 26, 2025)](https://bugbounty.meta.com/blog/15th-anniversary-2025/); [SecurityWeek](https://www.securityweek.com/meta-paid-out-4-million-via-bug-bounty-program-in-2025/)
- Notable 2025 reports: a University of Vienna study that enumerated WhatsApp accounts at scale using only public information, an incomplete-validation bug in WhatsApp, and arbitrary code execution in Oculus. Meta also launched a "WhatsApp Research Proxy" tool for protocol research, open at first only to some long-time researchers, and widened a pilot program to cover abuse issues. — [Meta Bug Bounty blog](https://bugbounty.meta.com/blog/15th-anniversary-2025/); [TechRadar](https://www.techradar.com/pro/security/meta-is-spending-millions-on-bug-bounties-and-security-tools-to-boost-whatsapp-security)
- In 2024 Meta paid about $2.3M on nearly 10,000 reports, of which about 600 were valid. — [Meta Engineering, "Looking back at our bug bounty program in 2024" (Feb 13, 2025)](https://engineering.fb.com/2025/02/13/security/looking-back-at-our-bug-bounty-program-in-2024/); [SecurityWeek](https://www.securityweek.com/meta-paid-out-over-2-3-million-in-bug-bounties-in-2024/)
- Some researchers have complained about how Meta handles bounties. — [Cybernews](https://cybernews.com/news/meta-bug-bounties-white-hatters-complain/)
- facebook.com's security.txt lists Contact `https://www.facebook.com/whitehat/report/`, Policy `bugbounty.meta.com` and a vulnerability disclosure policy, Acknowledgments (the leaderboard), and Expires 2027-01-07. — [facebook.com/.well-known/security.txt](https://www.facebook.com/.well-known/security.txt), checked 2026-12-08

**Google / YouTube (in-house VRP, bughunters.google.com)**
- 2025 was the VRP's biggest year: about $17.1M paid to 747 researchers, more than 40% above 2024. The highest single reward was $250,000. Google has paid $81.6M since the VRP launched in 2010. — [Google, "VRP 2025 Year in Review" (Mar 31, 2026)](https://blog.google/security/vrp-2025-year-in-review/); [SecurityWeek](https://www.securityweek.com/google-paid-out-17-million-in-bug-bounty-rewards-in-2025/)
- In 2024 Google paid $11.8M to 660 researchers. — [heise](https://heise.de/-11212198)
- 2025 live-hacking events ("bugSWAT"): AI bugSWAT in Tokyo (70+ reports, more than $400K), Cloud bugSWAT in Sunnyvale (130 reports, $1.6M), Las Vegas (77 reports, $380K), and Mexico/ESCAL8 (107 reports, $566K). The AI VRP was split out of the Abuse VRP into its own program. — [Google VRP 2025 review](https://blog.google/security/vrp-2025-year-in-review/)
- TechRadar reported $350K from the AI VRP in 2025 and $890K in total AI-related payouts. This is secondary reporting. — [TechRadar](https://www.techradar.com/pro/security/google-paid-over-usd17-million-to-bug-hunters-in-2025)
- google.com and youtube.com serve the same security.txt: Contact `g.co/vulnz` and `security@google.com`, a PGP Encryption key, Policy `g.co/vrp`, Acknowledgments at bughunters.google.com, and Expires 2030-04-01. YouTube is covered by the Google VRP. — [google.com security.txt](https://www.google.com/.well-known/security.txt); [youtube.com security.txt](https://www.youtube.com/.well-known/security.txt), checked 2026-12-08

**X / Twitter (HackerOne)**
- The program now runs as a joint "X / xAI" program on HackerOne. An aggregator lists about $1.96M in total bounties. — [HackerOne: X / xAI](https://hackerone.com/x); figures via search snippet, not verified on the page
- Notable bug: a 2021 code change created an API flaw that returned the account linked to a submitted email or phone number. A researcher reported it through HackerOne in January 2022 and was paid $5,040, and Twitter fixed it on Jan 13, 2022. Attackers had already used it (reportedly in Dec 2021) to build a 5.4M-account dataset, which was sold in July 2022 and later posted for free. Twitter first said it had "no evidence" of exploitation and later confirmed it. — [TechCrunch (Aug 5, 2022)](https://techcrunch.com/2022/08/05/twitter-zero-day-vulnerability-millions/); [Schneier on Security](https://www.schneier.com/blog/archives/2022/08/twitter-exposes-personal-information-for-5-4-million-accounts.html); [The Register](https://www.theregister.com/2022/07/25/twitter_investigates_data_breach/)
- x.com and twitter.com serve a security.txt with Contact `hackerone.com/twitter`, but its Expires date is 2024-01-01. Under RFC 9116 that file is stale. — [x.com security.txt](https://x.com/.well-known/security.txt), checked 2026-12-08

**TikTok (HackerOne)**
- TikTok's HackerOne program shows about $3.9M in total bounties. Average payouts are about $500 for low severity and $6,150 for high. — [HackerOne: TikTok](https://hackerone.com/tiktok/hacktivity) (search-snippet figures; the page needs JavaScript and could not be fetched)
- tiktok.com/.well-known/security.txt returned an HTML page, not a text/plain security.txt, so TikTok effectively has none. — live check 2026-12-08

**Reddit (HackerOne)**
- The HackerOne listing shows a launch in April 2021, about $1.15M in total bounties, and typical payouts of $250 to $15,000 depending on severity. — [HackerOne: Reddit](https://hackerone.com/reddit?type=team) (search-snippet figures)
- reddit.com returned HTTP 403 for /.well-known/security.txt, probably because its bot blocking rejected curl. The result is inconclusive. — live check 2026-12-08

**Snapchat (HackerOne)**
- The minimum reward is $250. Listed payouts go up to about $35,000 for critical server-side remote code execution. — [HackerOne: Snapchat](https://hackerone.com/snapchat)
- security.txt Contact and Policy both point to `hackerone.com/snapchat`, Acknowledgements to its hacktivity page, and Preferred-Languages is en. — [snapchat.com security.txt](https://www.snapchat.com/.well-known/security.txt), checked 2026-12-08

**LinkedIn (HackerOne)**
- www.linkedin.com/.well-known/security.txt lists Contact `hackerone.com/linkedin` and a LinkedIn help page, with Policy `hackerone.com/linkedin?view_policy=true`. — [LinkedIn security.txt](https://www.linkedin.com/.well-known/security.txt), checked 2026-12-08

**Discord**
- Discord's security.txt lists Contact `discord.com/security`, `bugbounty@discordapp.com` and `security@discord.com`, with Policy `discord.com/security` and Expires 2029-08-12. — [discord.com security.txt](https://discord.com/.well-known/security.txt), checked 2026-12-08

**Industry context**
- HackerOne's October 2025 Hacker-Powered Security Report says programs on its platform paid $81M over the year, up 13%. — [Cybersecurity News](https://cybersecuritynews.com/hackerone-bug-bounty-paid/)

**security.txt (RFC 9116)**
- RFC 9116, "A File Format to Aid in Security Vulnerability Disclosure", was published in April 2022 by E. Foudil and Y. Shafranovich. It defines a plain-text file at `/.well-known/security.txt` and requires the `Contact` and `Expires` fields. Optional fields include `Encryption`, `Acknowledgments`, `Policy`, `Preferred-Languages`, `Canonical` and `Hiring`. — [RFC 9116 (rfc-editor.org)](https://www.rfc-editor.org/rfc/rfc9116)

### Inferences
- Two models show up here. Very large companies (Meta, Google) run in-house programs with their own triage teams, research tools (such as the WhatsApp proxy) and live events. Mid-size platforms hand intake and triage to HackerOne.
- The Twitter 2022 case shows that a bounty only fixes the bug. Data already scraped before the fix still leaks, so a bounty does not replace detecting abuse that is already happening.
- X's file that expired in 2024 shows that security.txt needs regular upkeep. A small site can put the Expires renewal on a calendar.

### Gaps
- Launch years for the TikTok, Snapchat, X/Twitter, Discord and LinkedIn programs could not be confirmed from primary sources. HackerOne pages render with JavaScript and could not be fetched. LinkedIn's HackerOne program has been reported as invite-only or private, but this was not verified.
- Meta's launch year: its blog calls 2025 the "15th anniversary", which points to 2010, but other sources often give 2011. This conflict was not resolved.
- Discord's payout totals and bounty platform were not found.
- Records for the largest single bounties beyond Google's 2025 maximum of $250K were not verified.
- The Reddit 403 result could not be retried with a browser.

## Q2. How do these platforms fight bots, fake accounts, spam, scraping, brute force and enumeration?

### Takeaway
The big platforms use layers of defense: blocking at signup, machine-learning classifiers that use social-graph signals (Meta's DEC), real-time rule engines (Meta's Sigma), rate and read limits (X in 2023), and legal action (LinkedIn v. hiQ). Two of the most damaging incidents, Meta's 533M scrape and Twitter's 5.4M leak, came from contact lookup features that could be abused to enumerate phone numbers or emails. Regulators have fined companies for this kind of failure.

### Cited Findings
**Fake accounts (Meta transparency)**
- Meta does not count account creation attempts blocked at signup in its fake-account metrics. It says the number of accounts actioned changes over time because attackers keep creating accounts. — [Meta Transparency Center: Fake Accounts](https://transparency.meta.com/reports/community-standards-enforcement/fake-accounts/)
- From 2026, Meta publishes integrity reports twice a year. The H1 2026 release included the H2 2025 Community Standards Enforcement Report. — [Meta Integrity Reports H1 2026](https://transparency.meta.com/reports/integrity-reports-h1-2026/)
- Meta estimates fake accounts at about 4% of its audience. Social Media Today reported in Q2 2025 that Meta was removing fewer fake accounts. — [Social Media Today](https://www.socialmediatoday.com/news/meta-content-enforcement-widely-viewed-content-report-q2-2025/758814/)
- Meta said it removed 10.9M accounts linked to scam centers in Southeast Asia and the Middle East in 2025. — search-snippet summary of Meta transparency material; primary page not verified

**Meta's ML and rule systems**
- Deep Entity Classification (DEC), presented at USENIX Security 2021 by Facebook and Georgia Tech researchers, scores each account using features gathered from its neighbors in the social graph. The idea is that fake accounts can look normal on their own, but their connections are hard to fake. One model covers several abuse types, including scams, spam and adult content. — [USENIX Security '21 paper](https://www.usenix.org/conference/usenixsecurity21/presentation/xu-teng); [Meta Research](https://research.facebook.com/publications/deep-entity-classification-abusive-account-detection-for-online-social-networks/)
- MIT Technology Review (Mar 2020) reported that DEC uses more than 20,000 features per account and trains in two stages. First a model learns from large amounts of low-precision automatic labels, then a smaller model is fine-tuned on high-quality human labels. Facebook said DEC helped hold fake accounts to about 5% of monthly active users. — [MIT Technology Review](https://www.technologyreview.com/2020/03/04/905551/how-facebook-uses-machine-learning-to-detect-fake-accounts/); [Fortune](https://fortune.com/2020/03/04/facebook-a-i-fake-accounts-disinformation/)
- Sigma is Meta's rule engine. Every interaction on Facebook triggers Sigma to check a set of policies for that type of interaction, to catch spam, phishing and malware links. The policies were moved from the in-house FXL language to Haskell using the Haxl library, which Meta open-sourced in 2014. In 2015 Sigma classified tens of billions of actions per day across Facebook and Instagram. — [Meta Engineering, "Fighting spam with Haskell" (Jun 26, 2015)](https://engineering.fb.com/2015/06/26/security/fighting-spam-with-haskell/); [SPLASH 2015 talk](https://2015.splashcon.org/details/splash2015-splash-i/8/Fighting-Spam-with-Haskell)

**Scraping and phone-number enumeration**
- Meta's 533M scrape: between May 2018 and Sept 2019, attackers abused Facebook's contact importer to match phone numbers to profiles. In Nov 2022 Ireland's Data Protection Commission (DPC) fined Meta €265M for breaching GDPR Art. 25(1)–(2), which requires data protection by design and by default, and ordered corrective measures. — [TechCrunch (Nov 28, 2022)](https://techcrunch.com/2022/11/28/facebook-gdpr-penalty/); [NBC News](https://www.nbcnews.com/tech/tech-news/irish-watchdog-fines-meta-265m-euros-latest-privacy-case-rcna59027); [BleepingComputer](https://www.bleepingcomputer.com/news/security/meta-fined-265m-for-not-protecting-facebook-users-data-from-scrapers/)
- Twitter's 5.4M email/phone lookup leak (2021–22) was the same kind of enumeration flaw (see Q1). — [TechCrunch](https://techcrunch.com/2022/08/05/twitter-zero-day-vulnerability-millions/)
- The 2025 WhatsApp enumeration study, which used only public information, was reported through Meta's bug bounty. — [Meta Bug Bounty blog](https://bugbounty.meta.com/blog/15th-anniversary-2025/)
- LinkedIn v. hiQ: in April 2022 the Ninth Circuit left the CFAA question in hiQ's favor for scraping public data. In Nov 2022 the district court found that hiQ had breached LinkedIn's User Agreement, which bans scraping and fake profiles. In Dec 2022 a consent judgment ordered hiQ to pay $500,000, permanently barred it from scraping LinkedIn, and required it to delete its scraped data and code. — [Morgan Lewis (Dec 2022)](https://www.morganlewis.com/blogs/sourcingatmorganlewis/2022/12/linkedin-v-hiq-landmark-data-scraping-suit-provides-guidance-to-data-scrapers-and-web-operators); [Proskauer](https://newmedialaw.proskauer.com/2022/12/08/hiq-and-linkedin-reach-proposed-settlement-in-landmark-scraping-case/); [ZwillGen](https://www.zwillgen.com/alternative-data/hiq-v-linkedin-wrapped-up-web-scraping-lessons-learned/)

**Rate and read limits (X/Twitter, 2023)**
- On July 1, 2023, Musk announced temporary daily limits on reading posts: 6,000 for verified accounts, 600 for unverified and 300 for new unverified accounts. He blamed "extreme levels of data scraping" and "system manipulation". The limits were raised the same day, and reports differ on the numbers: either 8,000/800/400 or 10,000/1,000/500. Users saw "Rate limit exceeded" errors. Critics questioned whether scraping was really the cause. — [TechCrunch (Jul 1, 2023)](https://techcrunch.com/2023/07/01/twitter-imposes-limits-on-the-number-of-tweets-users-can-read-amid-extended-outage/); [Engadget](https://www.engadget.com/twitter-puts-strict-cap-on-how-many-tweets-users-can-read-each-day-182623928.html); [The Register](https://www.theregister.com/2023/07/03/twitter_rate_limits_itself_into/)

**Taxonomy**
- The OWASP Automated Threats to Web Applications project lists named bot threats, including OAT-007 Credential Cracking (brute force), OAT-008 Credential Stuffing, OAT-011 Scraping, OAT-019 Account Creation and OAT-017 Spamming. — [OWASP Automated Threats](https://owasp.org/www-project-automated-threats-to-web-applications/)

### Inferences
- Every platform puts friction at signup (blocking, CAPTCHAs, phone checks) and then keeps watching account behavior and connections over time. A fake account that gets past signup can still be caught later by DEC-style signals.
- Endpoints that turn a phone number or email into a profile are the riskiest. Regulators (DPC, Art. 25) treat leaving them open to mass lookups as a privacy-by-design failure.
- The X case shows that blunt rate limits work against scrapers but also hurt ordinary users. Per-endpoint, per-account and per-IP limits tuned to the threat do less collateral damage.

### Gaps
- Exact Facebook fake-account removal numbers for 2025 and 2026 (historically in the billions per year) could not be extracted because the transparency pages are rendered with JavaScript. A report writer should cite the Transparency Center and give no number, or check the CSER download.
- No primary-source details were found on device fingerprinting at these companies, or on anti-abuse practices at TikTok, Discord, Snapchat or Reddit. No details on how reCAPTCHA works inside Google's own services were gathered.
- No primary source was found on what corrective measures the DPC ordered.

## Q3. What practical lessons can a small website apply?

### Takeaway
A small site can borrow a scaled-down version of each big-platform defense: rate-limit login, signup and lookup endpoints; add a CAPTCHA such as Turnstile or reCAPTCHA where abuse happens; never reveal whether an account exists; publish a security.txt and a short disclosure page; and log and alert on authentication anomalies.

### Cited Findings
- **Publish security.txt.** Only `Contact` and `Expires` are required. Facebook, Google, Discord, Snapchat and LinkedIn all publish one, and X's expired file shows why the Expires date needs renewing. — [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116); live checks above
- **Have a disclosure channel before thinking about a bounty.** Smaller platforms such as Snapchat and Reddit pay from $250 and send everything to one policy page. A small site can offer thanks or a hall of fame instead of cash, using the `Acknowledgments` field. — [HackerOne: Snapchat](https://hackerone.com/snapchat); [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116)
- **Block account enumeration.** Login, signup, "forgot password" and contact lookup should return the same response whether or not an account exists, and should be rate-limited. This is the flaw behind both Meta's 533M scrape and Twitter's 5.4M leak. — [TechCrunch on Meta fine](https://techcrunch.com/2022/11/28/facebook-gdpr-penalty/); [TechCrunch on Twitter](https://techcrunch.com/2022/08/05/twitter-zero-day-vulnerability-millions/); [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- **Rate-limit authentication and expensive endpoints** to slow brute force and credential stuffing (OWASP OAT-007 and OAT-008) and scraping (OAT-011). Return HTTP 429 and add growing delays or lockouts. — [OWASP Automated Threats](https://owasp.org/www-project-automated-threats-to-web-applications/); [OWASP Credential Stuffing Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html)
- **Add a CAPTCHA on signup and other forms.** Cloudflare Turnstile is a free CAPTCHA alternative that usually needs no puzzle from the user. The server must verify the token through the siteverify API. — [Cloudflare Turnstile docs](https://developers.cloudflare.com/turnstile/)
- **Write and enforce terms that ban scraping.** In hiQ, LinkedIn won on breach of contract even though its CFAA claim had failed. — [Morgan Lewis](https://www.morganlewis.com/blogs/sourcingatmorganlewis/2022/12/linkedin-v-hiq-landmark-data-scraping-suit-provides-guidance-to-data-scrapers-and-web-operators)
- **Use cheap checks first.** Meta's Sigma runs fast checks before expensive data fetches. A small site can do the same: check rate limits and simple heuristics first, and only call a CAPTCHA or reputation service when a request looks suspicious. — [Meta Engineering, Sigma/Haxl](https://engineering.fb.com/2015/06/26/security/fighting-spam-with-haskell/)

### Inferences
- A good order of work for a small site: (1) security.txt and a disclosure page, (2) generic auth responses that don't reveal accounts, plus rate limits, (3) Turnstile or reCAPTCHA on signup, login and contact forms, (4) logging failed logins and signups by IP and account, with alerts on spikes.
- Graph-based ML like DEC is beyond a small site. The basic idea still carries over: judge an account by its behavior and connections, such as signup velocity per IP or per email domain, not by its profile alone.

### Gaps
- No primary source was gathered that gives specific rate-limit numbers for small sites. Values like 5–10 login attempts per account per 15 minutes are common practice but are not cited here.
- The Turnstile versus reCAPTCHA comparison (privacy, pricing in 2026) was not researched in depth.
