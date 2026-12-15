# Social Giants' Breaches Teach Small Sites Security

The biggest social platforms rarely got hurt by exotic hacking. Most of their worst incidents came from basic failures: passwords written into log files, "find my friends" lookups with no speed limit, employees tricked into handing over login codes, and outside support vendors holding sensitive data. Today their defenses rest on a few ideas a student can copy. They make the safe choice the default (default two-factor login, passkeys, auto-escaping web frameworks, HTTPS everywhere). They slow down automated abuse with rate limits and bot detection. They collect less data and control who can read it. They invite outside researchers to report bugs. The defaults matter more than any amount of advice. When two-factor login was optional at Twitter, only **about 2.3–2.6% of accounts turned it on**, but when Google switched it on automatically for **more than 150 million users**, account takeovers among those users **fell by 50%**. Regulators now punish design failures as well as hacks: Meta has been fined **€265M** because its contact lookup tool could be abused and **€91M** for storing passwords in plain text inside its own systems. For a small website such as a Teacher Project security-checker, nearly everything that matters comes from free libraries, a handful of HTTP headers and a few disciplined habits. The checklist at the end lists them.

## Account takeover is beaten by defaults, not by advice

**Two-factor authentication (2FA)**, also called MFA, means you need something besides your password to log in, such as a code from an app. Every platform covered here offers an **authenticator app (TOTP)**, an app that shows a new six-digit code every 30 seconds. Most also offer SMS codes, and the larger ones add hardware security keys or **passkeys**. A passkey replaces the password with a cryptographic key stored on your phone or computer. LinkedIn tells users the authenticator app is its "preferred" method ([LinkedIn Help](https://www.linkedin.com/help/linkedin/answer/a1354987)), and Discord added security keys and Face ID/Touch ID-style logins for all users in late 2023 ([Discord](https://discord.com/blog/how-discord-modernized-mfa-with-webauthn)).

The adoption numbers explain why defaults matter so much. For the second half of 2020, Twitter reported that **only 2.3% of active accounts** had any 2FA enabled, and it called the low uptake "an unfortunate challenge across the industry" ([BleepingComputer](https://www.bleepingcomputer.com/news/security/twitter-reveals-surprisingly-low-two-factor-auth-2fa-adoption-rate/?web_view=true)). A year later the figure had barely moved, to 2.6% ([ITPro](https://www.itpro.com/marketing-comms/social-media/368696/twitter-reports-largest-ever-data-requests-new-transparency-report)). Google instead enrolled users automatically. More than 150 million accounts, including over 2 million YouTube creators, were switched on, and compromises among them **dropped by half** ([ITPro](https://www.itpro.com/security/two-factor-authentication-2fa/362200/google-claims-default-2fa-reduced-account-breaches-by)). Even the weakest second factor helps a great deal. In Google's 2019 study with NYU and UC San Diego, an SMS code blocked **100% of automated bots, 96% of bulk phishing and 76% of targeted attacks**, and security keys blocked all three types completely ([Google Security Blog](https://security.googleblog.com/2019/05/new-research-how-effective-is-basic.html)).

The industry is nonetheless moving away from SMS. SMS codes can be stolen through **SIM swapping**, where a criminal tricks a phone company into moving your number to their SIM card ([Kaspersky](https://www.kaspersky.com/blog/how-to-protect-your-account-from-sim-swapping/53337/)). The US standards body NIST now classes SMS as a "restricted" method ([NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html)). Twitter limited SMS 2FA to paying subscribers in March 2023 and said "bad actors" were abusing it ([Twitter blog](https://blog.Twitter.com/en_us/topics/product/2023/an-update-on-two-factor-authentication-using-sms-on-twitter)). Critics such as Sophos argued the change put security behind a paywall and would leave many people with no 2FA at all ([Sophos](https://www.sophos.com/en-us/blog/twitter-tells-users-pay-up-if-you-want-to-keep-using-insecure-2fa)). Passkeys are the replacement. Google made them the **default sign-in for all personal accounts in October 2023** ([Google](https://blog.google/technology/safety-security/passkeys-default-google-accounts/)), and by May 2024 they had been used more than a billion times across over 400 million accounts, according to Google's own unaudited figures ([Google Security Blog](https://security.googleblog.com/2024/05/passkeys-on-your-phone-computer-and-security-keys.html)). TikTok (iOS, July 2023), WhatsApp (Android, October 2023), X (2024) and Facebook (June 2025) followed ([TechCrunch](https://techcrunch.com/2023/07/18/tiktok-introduces-passkey-support-for-ios-devices); [TechCrunch](https://techcrunch.com/2023/10/17/whatsapp-is-launching-passkey-support-on-android); [TechCrunch](https://techcrunch.com/2024/08/15/x-begins-rolling-out-support-for-passkeys-on-android/); [Meta](https://about.fb.com/news/2025/06/introducing-passkeys-facebook-easier-sign-in/)). Most of them added passkeys alongside passwords rather than replacing them, so the password often remains a weak way in.

Passkeys resist phishing because each one is **locked to a single website address**. As Discord puts it, "ONLY discord.com can request you to login with WebAuthn with your Discord credentials" ([Discord](https://discord.com/blog/how-discord-modernized-mfa-with-webauthn)). The same feature has a cost. When X retired the twitter.com domain, it forced users to re-register their security keys and passkeys by 10 November 2025 or be locked out ([TechCrunch](https://techcrunch.com/2025/10/27/psa-re-register-your-hardware-2fa-key-for-x-before-nov-10-to-avoid-getting-locked-out)).

### Recovery, sessions and stored passwords are the soft spots

Strong login protection is wasted if the "forgot my password" path is easy. Attackers have used credential stuffing to abuse Instagram's recovery process ([Trend Micro](https://www.trendmicro.com/vinfo/mx/security/news/cybercrime-and-digital-threats/new-bait-used-in-instagram-profile-hacking-scheme)). **Credential stuffing** means trying username/password pairs leaked from other sites. Attackers also allegedly talked Meta's AI support assistant into changing the recovery email on Instagram accounts ([Bitdefender](https://www.bitdefender.com/en-au/blog/hotforsecurity/hackers-hack-instagram-ask-meta-ai)). Meta's answer, tested from October 2024, is a **video-selfie check** compared against profile photos, with the face data deleted afterward ([Meta](https://about.fb.com/news/2024/10/testing-combat-scams-restore-compromised-accounts/amp/)). Malwarebytes warned that deepfakes might defeat it ([Malwarebytes](https://www.malwarebytes.com/blog/news/2024/10/upload-a-video-selfie-to-get-your-facebook-or-instagram-account-back)). In practice, **an account is only as safe as its easiest recovery path**.

A stolen **session token** is just as dangerous. This is the cookie that keeps you logged in, and malware that steals it "bypasses your multi-factor authentication entirely" ([SecurityScientist](https://www.securityscientist.net/blog/12-questions-and-answers-about-discord-token/)). This is why Meta's Security Checkup has users review "where you're logged in" and turn on login alerts ([Meta Help](https://www.meta.com/help/meta-account/553000504008092/?ref=gtm)).

How passwords are stored is the last line of defense. Passwords should never be saved directly. They should be run through a **hash**, a one-way scramble, that is deliberately slow. OWASP recommends **Argon2id** (at least 19 MiB memory, 2 iterations, parallelism 1), or bcrypt with a cost of at least 10 for older systems ([OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)). NIST's 2025 rules also overturn some familiar habits ([NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html)):

- passwords must be at least 15 characters when they are the only factor, or 8 when used with MFA
- sites must accept passwords of at least 64 characters
- no forced "must include a symbol" rules
- no forced periodic password changes
- no security questions
- allow pasting, so password managers work
- check new passwords against lists of breached passwords
- limit failed login attempts, which NIST calls "the primary defense against online attacks"

Facebook's historic "password onion" layered MD5, secret-keyed HMACs and scrypt ([cryptologie.net](https://cryptologie.net/posts/how-facebook-hash-its-passwords/)). A 2025 paper argues that starting the chain with MD5 actually weakened it ([arXiv](https://arxiv.org/abs/2510.12665)), so even sophisticated custom designs can backfire.

## Most famous breaches came from basics: logs, lookups, phishing and vendors

When the major incidents are lined up, the same handful of mistakes keeps appearing. None of them needed advanced hacking. Investigators of the 2020 Twitter hack stressed that it involved "no malware, no exploits, and no backdoors" ([NYDFS](https://www.dfs.ny.gov/reports_and_publications/press_releases/pr202010141)).

| Incident | What went wrong | Scale and consequence | Lesson |
|---|---|---|---|
| LinkedIn, 2012 (resurfaced 2016) | Passwords stored as **unsalted SHA-1**, a fast hash with no random "salt" added | First thought to be 6.5M hashes; ~117M email/password pairs sold in 2016 ([TechCrunch](https://techcrunch.com/2016/05/18/117-million-linkedin-emails-and-passwords-from-a-2012-hack-just-got-posted-online); [Engadget](https://www.engadget.com/2016/05/19/linkedin-hack-password/)) | Use a slow, salted hash; breaches come back years later |
| Facebook "View As", 2018 | Three-bug chain in a "see your profile as someone else" feature leaked login tokens | ~30M tokens stolen; ~90M reset ([Facebook](https://about.fb.com/news/2018/10/update-on-security-issue/); [Facebook](https://about.fb.com/news/2018/09/security-update)) | "Act as another user" features are high-risk; tokens must be revocable |
| Twitter, 2018 | A bug wrote passwords to an internal log before hashing | All 330M+ users told to change passwords ([KrebsOnSecurity](https://krebsonsecurity.com/2018/05/twitter-to-all-users-change-your-password-now/)) | Never log secrets |
| Facebook, disclosed 2019 | Internal apps logged passwords in plain text since ~2012 | Hundreds of millions affected ([KrebsOnSecurity](https://krebsonsecurity.com/2019/03/facebook-stored-hundreds-of-millions-of-user-passwords-in-plain-text-for-years/)); **€91M fine** in 2024, €16M of it for failing to notify and document ([Irish DPC](https://www.dataprotection.ie/en/news-media/press-releases/DPC-announces-91-million-fine-of-Meta)) | Scrub logs; report breaches properly |
| Facebook contact importer, 2018–19 | Attackers matched phone numbers to profiles in bulk | **533M users** posted online in 2021 ([Meta](https://about.fb.com/news/2021/04/facts-on-news-reports-about-facebook-data/)); **€265M fine** under GDPR "privacy by design" ([TechCrunch](https://techcrunch.com/2022/11/28/facebook-gdpr-penalty)) | Rate-limit and monitor lookup features |
| Snapchat Find Friends, 2014 | Same lookup flaw, no rate limit; ignored a warning from four months earlier | 4.6M usernames and phone numbers ([Huntress](https://www.huntress.com/threat-library/data-breach/snapchat-data-breach)) | Act on reports quickly |
| Twitter, 2020 | Phone scammers posing as IT staff got credentials from four employees, then used internal admin tools | Celebrity accounts hijacked; ~$118K stolen; no CISO at the time ([NYDFS](https://www.dfs.ny.gov/reports_and_publications/press_releases/pr202010141)) | Phishing-resistant MFA and least-privilege admin tools |
| Twitter API, 2021–22 | An endpoint revealed which account owned a given email or phone number | 5.4M-account dataset sold, even though a bug bounty hunter reported the flaw ([TechCrunch](https://techcrunch.com/2022/08/05/twitter-zero-day-vulnerability-millions/)) | Never confirm whether an account exists |
| Reddit, 2018 and 2023 | SMS codes intercepted (2018); a fake intranet page captured a password plus app code (2023) | Old database backup, source code and internal docs exposed ([The Register](https://www.theregister.com/2018/08/01/reddit_hacked_sms_2fa/); [The Register](https://www.theregister.com/2023/02/10/reddit_security_incident/)) | Only domain-locked keys and passkeys stop live phishing |
| Discord, 2023 and 2025 | Both came through outsourced customer support | 2025: ~70,000 government ID photos from age-check appeals exposed ([Discord](https://discord.com/press-releases/update-on-security-incident-involving-third-party-customer-service)) | Vendor risk is your risk; don't keep IDs |
| TikTok, 2020–2024 | Deep-link and WebView flaws (CVE-2022-28799); a 2024 zero-day where simply opening a DM hijacked accounts | CNN's account taken over ([Microsoft](https://microsoft.com/security/blog/2022/08/31/vulnerability-in-tiktok-android-app-could-lead-to-one-click-account-hijacking); [Axios](https://www.axios.com/2024/06/07/tiktok-malware-account-takeovers-cnn)) | Treat any user-supplied content and links as hostile |

Three patterns stand out. The first is **enumeration**, meaning a feature that answers "does this phone number or email have an account?". It has hit Snapchat (2014), Facebook (2018–19), Twitter (2022) and Instagram again in January 2026. In that last case Meta said it "fixed an issue that allowed an external party to request password reset emails" while denying any breach ([TechCrunch](https://techcrunch.com/2026/01/11/instagram-says-theres-been-no-breach-despite-password-reset-requests)). Meta argued that its 533M case was "scraping," not hacking, but the regulator still treated the feature's design as the failure.

The second is that **ordinary MFA codes do not stop a live phisher**. Reddit replaced SMS with app codes after 2018 and was phished anyway in 2023, because a fake page can simply pass the typed code on to the real site. The 2023 story also has a positive side: the employee reported the mistake quickly and was not punished, which kept the damage contained ([Malwarebytes](https://www.malwarebytes.com/blog/news/2023/02/reddit-systems-compromised-by-phish-attack-heres-what-you-need-to-do-next)).

The third is that **fixing a bug does not undo past abuse**. Twitter paid a bounty for its lookup flaw, but data scraped before the fix was still sold. Logs that let you check whether a flaw was exploited matter as much as the patch itself.

## Safe-by-default frameworks and a few headers do most web security

Big platforms treat **cross-site scripting (XSS)** as a design problem rather than a matter of developers being careful. XSS is the most common web bug class: an attacker gets their JavaScript to run on your page, for example through a comment containing a `<script>` tag. Facebook built XHP in 2010 so that "all variables are automatically escaped" ([HHVM docs](https://docs.hhvm.com/hack/XHP/introduction); [Facebook Engineering](https://engineering.fb.com/2010/02/09/developer-tools/xhp-a-new-way-to-write-php/)). "Escaped" means special characters are converted so the browser shows them as text instead of running them. React's JSX was inspired by XHP ([Facebook Engineering](https://engineering.fb.com/open-source/announcing-xhp-js-building-efficient-user-interface-components-with-hack-react-and-xhp/)). This is why React deliberately gives its raw-HTML escape hatch the alarming name `dangerouslySetInnerHTML`. Google went further with **Trusted Types**, a browser feature that blocks dangerous calls like `innerHTML` unless the value passed through an approved sanitizer ([Chrome for Developers](https://developer.chrome.com/docs/modern-web-guidance/guides/security/trusted-types.md.txt)). YouTube enforces it in production today (header snapshot taken 2026-12-08 with curl).

The browser's second safety net is a **Content Security Policy (CSP)**, a header that tells the browser which scripts it may run. Google's 2016 study of about 26,000 real-world policies found that **94.72% could be trivially bypassed**, mostly because they relied on lists of "trusted" domains that themselves hosted exploitable scripts ([Google Research](https://research.google/pubs/pub45542/)). Google's recommended "strict CSP" instead tags each allowed script with a random one-time **nonce**: `script-src 'nonce-{RANDOM}' 'strict-dynamic'; object-src 'none'; base-uri 'none';`. Google also recommends trying it first in "Report-Only" mode, which logs problems without blocking anything ([web.dev](https://web.dev/articles/strict-csp)).

A header snapshot of each homepage (logged out, 2026-12-08) shows that the giants are uneven. YouTube and Reddit sent strict nonce-based policies. Facebook, X, Discord, LinkedIn, Snapchat and TikTok rely on long domain allowlists, often with `'unsafe-inline'`, which is probably a consequence of heavy third-party code for ads, payments and CAPTCHAs. A brand-new student site with few third-party scripts can therefore ship **a stricter CSP than Facebook**.

The other headers are near-universal. Every site sent **HSTS** (HTTP Strict Transport Security), which tells browsers to use HTTPS only, and every site sent anti-**clickjacking** protection. Clickjacking means hiding a real site inside an invisible frame to trick clicks, and the protection is `X-Frame-Options` DENY/SAMEORIGIN or CSP `frame-ancestors`.

HTTPS itself became universal only after public embarrassment. In 2010 the Firesheep browser extension let anyone on café Wi-Fi hijack Facebook and Twitter sessions ([Dark Reading](https://www.darkreading.com/risk/facebook-adopts-secure-web-pages-by-default)). Twitter made HTTPS the default for all users by February 2012 ([eWeek](https://www.eweek.com/security/twitter-enables-https-for-all-users/)), and Facebook completed its move on 31 July 2013 ([Facebook Engineering](https://engineering.fb.com/2013/07/31/security/secure-browsing-by-default/)).

**Cross-site request forgery (CSRF)** tricks your logged-in browser into submitting a request to another site, such as "change my email," without your knowledge. Large sites stack several defenses against it. TikTok's `tt_csrf_token` and X's `ct0` cookies show that anti-CSRF tokens are in use, and cookies carry `Secure`, `HttpOnly` and `SameSite` flags. Chrome made `SameSite=Lax` the default for all users in August 2020 ([Chromium](https://www.chromium.org/updates/same-site)), but OWASP warns that SameSite "does not replace a proper CSRF defense". OWASP recommends using your framework's built-in protection, and notes that "XSS can defeat all CSRF mitigation techniques" ([OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)).

Behind the scenes, Meta and Google run automated **static analysis**, tools that read code looking for bugs before it ships, and show the results inside code review. Meta's Zoncolan scans over 100 million lines of code in under 30 minutes. In 2018 it flagged more than 1,100 significant issues, and **46% went straight to the code's author with no security engineer involved** ([Facebook Engineering](https://engineering.fb.com/2019/08/15/security/zoncolan/)). Its Python counterpart, Pysa, found 44% of Instagram's server issues in early 2020 ([Facebook Engineering](https://engineering.fb.com/2020/08/07/security/pysa/)). Google's Tricorder follows the same philosophy: show warnings when developers are already editing, and keep false alarms rare ([Google Research](https://research.google/pubs/tricorder-building-a-program-analysis-ecosystem/)). Supply-chain risk, meaning bugs or malware in the libraries you install, has climbed to **#3 in the OWASP Top 10:2025** ([OWASP](https://top10.owasp.org/2025)). For a small site the equivalent is a lockfile plus automatic dependency updates.

## Encryption only protects as well as its keys, and the biggest fines target data use

**End-to-end encryption (E2EE)** means only the people in a conversation hold the keys, so not even the company can read the messages. It is the clearest dividing line between platforms in 2026, and the picture moved in both directions this year.

| Platform | E2EE status (late 2026) |
|---|---|
| WhatsApp | Default for all messages since 2016 (Signal Protocol) ([Signal](https://signal.org/blog/whatsapp-complete/)) |
| Messenger | Default for personal chats, rollout from Dec 2023 ([Meta](https://about.fb.com/news/2023/12/default-end-to-end-encryption-on-messenger/)) |
| Instagram DMs | Opt-in E2EE **removed 8 May 2026**, reportedly over low uptake ([MacRumors](https://macrumors.com/2026/05/08/instagram-end-to-end-encryption/)) |
| TikTok DMs | Publicly **refused** E2EE in March 2026, citing child safety; uses "standard encryption" that staff can access ([TechCrunch](https://techcrunch.com/2026/03/04/tiktok-wont-add-end-to-end-encryption-to-direct-messages-report-says/)) |
| X Chat | Claims E2EE, but keys are stored on X's servers behind a **4-digit PIN** and there is no forward secrecy ([TechCrunch](https://techcrunch.com/2025/09/05/x-is-now-offering-me-end-to-end-encrypted-chat-you-probably-shouldnt-trust-it-yet/); [X Help](https://help.x.com/en/using-x/about-chat)) |
| Discord | All voice/video calls E2EE since March 2026 (DAVE protocol); **text is not**, so it can be moderated ([Discord](https://discord.com/blog/every-voice-and-video-call-on-discord-is-now-end-to-end-encrypted); [EFF](https://www.eff.org/deeplinks/2024/09/discords-end-end-encryption-voice-and-video-step-forward-privacy-all)) |
| Snapchat | Snaps (photos/videos) E2EE since 2019, text chats not; current scope unclear ([NZ Herald](https://nzherald.co.nz/business/snapchat-beefs-up-security-for-messages/6N5ZSYGDOLGXA532R6OWHEH7RE); [Proton](https://proton.me/blog/is-snapchat-safe)) |
| Google Messages | Android-to-Android E2EE; iPhone-to-Android RCS E2EE in beta since May 2026 ([Google](https://blog.google/products-and-platforms/platforms/android/android-ios-end-to-end-encrypted-rcs-messaging)) |

No evidence was found of E2EE for Reddit chat, LinkedIn messages or YouTube.

The X example teaches the key idea: **where the keys live matters more than which cipher you use**. Encryption whose keys sit on the company's server behind a 4-digit PIN protects far less than the label suggests. X itself admits that "a malicious insider or X itself" could compromise its chats. Even true E2EE has a weak spot, because a server could quietly swap in a fake public key. WhatsApp (2023) and Messenger (2025) close that gap with **key transparency**, a public, auditable log of keys that Cloudflare independently checks ([Meta Engineering](https://engineering.fb.com/2023/04/13/security/whatsapp-key-transparency/); [Cloudflare](https://blog.cloudflare.com/key-transparency)). The platforms that keep content readable (TikTok, Discord text, Instagram) all cite moderation and child safety, and that privacy-versus-safety trade-off is a genuine, unresolved debate rather than simple negligence. Child-safety charities praised TikTok's decision while privacy experts criticized it ([IWF](https://www.iwf.org.uk/news-media/blogs/tik-tok-s-bold-step-puts-children-s-safety-before-the-rush-for-extreme-privacy-more-should-follow-their-example/); [Cybernews](https://cybernews.com/security/tiktok-end-to-end-encryption-privacy/)).

The largest penalties, though, were not about hackers at all. They were about **where data goes and why it was collected**:

- **Facebook, 2019:** the FTC imposed a **$5 billion** penalty and required an independent privacy committee and outside assessors ([FTC](https://ftc.gov/news-events/press-releases/2019/07/ftc-imposes-5-billion-penalty-sweeping-new-privacy-restrictions)).
- **Meta, 2023:** fined **€1.2 billion** for transferring EU users' data to the US ([EDPB](https://www.edpb.europa.eu/node/6052_en)).
- **LinkedIn, 2024:** fined **€310M** for ad profiling without a valid legal basis ([Irish DPC](https://www.dataprotection.ie/en/news-media/press-releases/irish-data-protection-commission-fines-linkedin-ireland-eu310-million)).
- **TikTok, 2025:** fined **€530M** because staff in China could access European data remotely ([Irish DPC](https://www.dataprotection.ie/news-media/latest-news/irish-data-protection-commission-fines-tiktok-eu530-million-and-orders-corrective-measures-following)).

The TikTok and LinkedIn decisions both included separate fines simply for failing to explain data use clearly to users. A small site will never face fines this size, but the principle scales down: **data you never collect cannot leak, be misused or be fined**.

## Platforms pay outsiders to find bugs and rate-limit everyone else

Every platform studied invites security researchers to report flaws, and the largest pay heavily. Meta paid **over $4M in 2025** on about 13,000 submissions, roughly 800 of them valid, and more than $25M over the program's life ([Meta Bug Bounty](https://bugbounty.meta.com/blog/15th-anniversary-2025/)). Google paid **$17.1M to 747 researchers in 2025**, with a top single reward of $250,000 and $81.6M paid since 2010 ([Google](https://blog.google/security/vrp-2025-year-in-review/)). X, TikTok, Reddit, Snapchat and LinkedIn outsource intake to HackerOne, where Snapchat's minimum reward is $250 ([HackerOne](https://hackerone.com/snapchat)). Bounty data also feeds back into engineering: Meta's Zoncolan rules target the bug classes researchers keep reporting.

The simplest piece of this system is a text file. **security.txt** (RFC 9116, 2022) sits at `/.well-known/security.txt` and tells researchers how to reach you. Only two fields, `Contact` and `Expires`, are required ([RFC 9116](https://www.rfc-editor.org/rfc/rfc9116)). Facebook, Google/YouTube, Discord, Snapchat and LinkedIn all serve one. In a live check on 2026-12-08, X's file had **expired on 1 January 2024** and TikTok served no valid file at all. Reddit's result was inconclusive because its bot blocking rejected the check. Snapchat's 2014 leak shows the cost of ignoring outside reports: researchers had warned the company four months earlier.

Against bots, spam and scraping, the platforms use layers. **Rate limiting** caps how many requests one user or IP address can make. X imposed blunt daily reading limits in July 2023 (initially 600 posts for unverified accounts), citing "extreme levels of data scraping". The limits frustrated ordinary users and were loosened the same day ([TechCrunch](https://techcrunch.com/2023/07/01/twitter-imposes-limits-on-the-number-of-tweets-users-can-read-amid-extended-outage/)). Meta's Sigma rule engine checks every action, tens of billions per day, against anti-spam policies, and it runs cheap checks before expensive ones ([Meta Engineering](https://engineering.fb.com/2015/06/26/security/fighting-spam-with-haskell/)). Its Deep Entity Classification model judges each account by more than 20,000 features of **its connections**, because fake accounts can look normal on their own but are hard to fake socially. Facebook said this helped hold fake accounts to about 5% of monthly users ([MIT Technology Review](https://www.technologyreview.com/2020/03/04/905551/how-facebook-uses-machine-learning-to-detect-fake-accounts/)). Legal terms are a layer too. LinkedIn won $500,000 and a permanent scraping ban against hiQ on breach-of-contract grounds ([Morgan Lewis](https://www.morganlewis.com/blogs/sourcingatmorganlewis/2022/12/linkedin-v-hiq-landmark-data-scraping-suit-provides-guidance-to-data-scrapers-and-web-operators)). For small sites, free CAPTCHAs such as Cloudflare Turnstile add bot friction with no puzzle for most users, as long as the server verifies the token ([Cloudflare](https://developers.cloudflare.com/turnstile/)). OWASP's Automated Threats list names the attacks to plan for, including credential stuffing, scraping and fake account creation ([OWASP](https://owasp.org/www-project-automated-threats-to-web-applications/)).

## What this means for a student-built security-checker site

A security-checker site has two jobs: it has to be secure itself, and it should check other sites for the same things the giants do. The research above supplies a ready-made list of things to test, because each check is something real platforms visibly do or visibly get wrong:

- a valid HTTPS redirect and HSTS header
- a CSP, and whether it is nonce-based or a weaker allowlist
- `X-Frame-Options` or `frame-ancestors`
- `X-Content-Type-Options: nosniff`
- a `Referrer-Policy`
- `Secure`/`HttpOnly`/`SameSite` cookie flags
- a security.txt that has not expired, which would catch X's file

MDN's free HTTP Observatory runs a similar set of checks and can be used to compare results ([MDN](https://developer.mozilla.org/en-US/observatory/docs/faq)).

The research notes did not cover one risk that applies specifically to a checker site, so this is general security knowledge rather than a sourced finding. A tool that fetches any URL a visitor types in can be abused to make your server request internal addresses or to hammer other sites. You should block private and local IP ranges, set timeouts and rate-limit scans. The site should also hold itself to its own standards. A checker that fails its own header test undermines its credibility, and as the YouTube and Reddit examples show, a small new site can realistically score better than most of the giants.

## Conclusion

The striking lesson from fifteen years of social-media security is that the most damaging failures were organizational and design failures, not cryptographic ones. A logging setting, a lookup endpoint with no rate limit, a support agent with too much power, a vendor holding ID photos: each was a "boring" decision that cost millions, and regulators now fine the design itself, including the failure to report a problem. The corollary is encouraging for students. The protections that matter most (slow password hashing, rate limits, generic error messages, strict headers, auto-escaping frameworks, passkeys) are free, standardized and often easier to adopt on a new small site than on a giant platform weighed down by legacy code and third-party scripts.

The second insight is that **defaults beat education**. Google's automatic enrollment achieved what years of "please turn on 2FA" messages could not, and framework auto-escaping stops XSS without relying on developers remembering to escape. When you design your site, make the secure path the one that happens without anyone choosing it. Then make the recovery path, the admin path and the "does this user exist?" path at least as hard to abuse as the login page.

## Practical checklist for a small website

The checklist below adapts the platform practices above to a small site. Where a single source supports an item, it is cited, and the starter header set at the end combines several sources.

**Accounts and login**
- [ ] Hash passwords with Argon2id (m ≥ 19 MiB, t = 2, p = 1), or bcrypt with cost ≥ 10, using a library. Never use MD5, SHA-1 or plain SHA-256 ([OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html))
- [ ] Require at least 15 characters for password-only accounts (8 when combined with MFA), allow at least 64 characters and pasting, and drop symbol rules, forced resets and security questions ([NIST](https://pages.nist.gov/800-63-4/sp800-63b.html))
- [ ] Reject common and breached passwords at sign-up and on password change ([NIST](https://pages.nist.gov/800-63-4/sp800-63b/passwords))
- [ ] Rate-limit login attempts per account and per IP, and return HTTP 429 when the limit is hit ([OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html))
- [ ] Offer TOTP 2FA, and passkeys if you can. Require them for admin accounts, and prompt users to turn them on rather than hiding them in settings
- [ ] Send new-login alerts, show a list of active sessions and offer a "log out everywhere" button
- [ ] Make recovery as hard to abuse as login: provide one-time backup codes, notify the old email when contact details change, and do not let anyone change recovery details without strong verification
- [ ] Consider "Sign in with Google" or another established identity provider to avoid building login and recovery yourself

**Never leak what exists**
- [ ] Give the same response on login, sign-up and "forgot password" whether or not the account exists ([OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html))
- [ ] Rate-limit every lookup, search and reset endpoint, and add Turnstile or reCAPTCHA to sign-up and contact forms ([Cloudflare](https://developers.cloudflare.com/turnstile/))

**Web app basics**
- [ ] Serve HTTPS only with a free Let's Encrypt certificate, and redirect HTTP to HTTPS ([Let's Encrypt](https://letsencrypt.org/))
- [ ] Use a framework that auto-escapes output (React, Vue, Angular or server templates) and never build HTML strings by hand
- [ ] Use the framework's built-in CSRF protection
- [ ] Set cookies to `Secure; HttpOnly; SameSite=Lax`
- [ ] Add security headers. Start the CSP in Report-Only mode, then enforce it ([web.dev](https://web.dev/articles/strict-csp)). A starter set:

```
Strict-Transport-Security: max-age=63072000; includeSubDomains
Content-Security-Policy: script-src 'nonce-RANDOM' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
Set-Cookie: session=...; Secure; HttpOnly; Path=/; SameSite=Lax
```

- [ ] Check your own site with the MDN HTTP Observatory, and with your own checker
- [ ] Commit a lockfile and turn on Dependabot or Renovate, because supply chain is OWASP 2025 risk #3 ([OWASP Top 10](https://top10.owasp.org/2025))
- [ ] Treat user-submitted URLs and content as hostile. For a checker site, block internal IP addresses, set timeouts and rate-limit scans

**Data and secrets**
- [ ] Collect only the data you need, set deletion periods and never store ID documents
- [ ] Configure logging to redact fields named `password`, `token` and `secret`, and never log full request bodies
- [ ] Keep API keys in environment variables or a secrets manager, never in Git (add `.env` to `.gitignore`)
- [ ] Use least-privilege database accounts, limit who can see production data, and review what any third-party service can access
- [ ] Publish a short, plain-language privacy notice

**Disclosure and response**
- [ ] Publish `/.well-known/security.txt` with `Contact` and `Expires`, and put a calendar reminder to renew it before it expires ([RFC 9116](https://www.rfc-editor.org/rfc/rfc9116))
- [ ] Thank reporters, for example with a hall of fame listed in `Acknowledgments`, and fix reported bugs quickly
- [ ] Log failed logins and sign-ups, and watch for spikes
- [ ] Write a one-paragraph incident plan covering who to notify and how to reset all sessions and passwords
