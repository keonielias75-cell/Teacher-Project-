# Notable Security Breaches at Social Media Platforms and Lessons Learned

(Research current to December 2026. Student audience. Each section gives date, scale, root cause, response, and lesson for a small website developer.)

## LinkedIn 2012 password breach (unsalted SHA-1)

### Takeaway
LinkedIn's June 2012 breach was first thought to involve about 6.5M password hashes. In May 2016, about 117M email/password pairs from the same breach went up for sale. The passwords were stored as unsalted SHA-1 hashes, which made cracking easy. Lesson: hash passwords with a slow, salted algorithm (bcrypt, scrypt or Argon2), and assume a breach can come back years later.

### Cited Findings
- **Date/scale:** The 2012 breach was first reported as about 6.5 million password hashes — [arXiv: Cryptographic Implications of the LinkedIn Data Breach](https://ar5iv.labs.arxiv.org/html/1703.06586)
- **Date/scale:** In May 2016, a seller called "Peace" offered 167M LinkedIn accounts. About 117M of them had both an email and a password hash. The asking price was about 5 bitcoin (about $2,200) — [TechCrunch, 18 May 2016](https://techcrunch.com/2016/05/18/117-million-linkedin-emails-and-passwords-from-a-2012-hack-just-got-posted-online); [Engadget, 19 May 2016](https://www.engadget.com/2016/05/19/linkedin-hack-password/)
- **Root cause:** The passwords were unsalted SHA-1 hashes, the same format as the original 6.5M leak — [Engadget](https://www.engadget.com/2016/05/19/linkedin-hack-password/)
- Some victims were still using the same password in 2016. Troy Hunt confirmed this by contacting them — [Trend Micro](https://www.trendmicro.com/vinfo/fr/security/news/cyber-attacks/2012-linkedin-breach-117-million-emails-and-passwords-stolen-not-6-5m)
- Fortune, citing Motherboard, described "Peace" as a Russian hacker — [Fortune](https://fortune.com/2016/05/18/linkedin-data-breach-email-password/)

### Inferences
- Without a salt, the same password always produces the same hash. That makes precomputed (rainbow-table) attacks and bulk cracking fast. Fast hashes like SHA-1 also let attackers try billions of guesses per second. A small developer should use a framework's built-in password hasher (bcrypt or Argon2) and never hash passwords themselves.
- The 4-year gap shows that a company's first estimate of a breach can badly undercount it. When users reuse passwords, one site's breach leads to credential-stuffing attacks on other sites.

### Gaps
- I did not find a primary LinkedIn statement for 2012 or 2016 in this research pass. The exact remediation steps (forced resets of the 117M accounts, moving to salted hashing) need confirmation from LinkedIn's blog.

## Facebook 2018 "View As" access-token breach

### Takeaway
A chain of three bugs in the "View As" feature let attackers steal access tokens that keep users logged in. They took about 29–30M tokens in September 2018. Facebook reset about 90M tokens and turned the feature off. Lesson: features that act on behalf of another user are high-risk. Session tokens are as valuable as passwords and must be revocable.

### Cited Findings
- **Date:** Facebook disclosed the breach on 28 Sep 2018. It reset access tokens for about 50M accounts and, as a precaution, for another 40M that had used "View As" in the past year — [Facebook Newsroom, 28 Sep 2018](https://about.fb.com/news/2018/09/security-update)
- **Scale (revised):** "Of the 50 million people whose access tokens we believed were affected, about 30 million actually had their tokens stolen." Attackers started from accounts they controlled, reached about 400,000 people automatically, then used friend lists to reach about 30M. For 14M people, attackers also accessed extra profile details. For 1M people, no information was accessed — [Facebook, "An Update on the Security Issue," Oct 2018](https://about.fb.com/news/2018/10/update-on-security-issue/)
- **Root cause window:** The vulnerability existed from July 2017 to September 2018 — [Facebook, Oct 2018 update](https://about.fb.com/news/2018/10/update-on-security-issue/)
- SecurityWeek reported the final figure as 29M. Facebook restored "View As" on 14 May 2019 after a security review — [SecurityWeek](https://www.securityweek.com/facebook-partially-restores-privacy-feature-abused-massive-breach/)
- **Regulatory:** In March 2022, the Irish DPC fined Meta €17M over 2018 security breaches. This is mentioned as context in coverage of the 2024 fine — [Irish Times / DPC coverage via search; DPC press release](https://www.dataprotection.ie/en/news-media/press-releases/DPC-announces-91-million-fine-of-Meta)

### Inferences
- Lesson for small developers: features like "impersonate user," "preview as" and admin "login as" need strict server-side checks on who the session belongs to. Tokens should be short-lived, and you need a way to invalidate all sessions at once.

### Gaps
- Facebook's posts do not give full technical detail of the three-bug chain (a video uploader bug plus a token generated for the wrong user). I did not verify those details from a primary source here.
- It is unclear whether the €17M 2022 DPC fine relates specifically to the View As incident or to a set of 12 breach notifications from 2018. Verify on the DPC site.

## Facebook plaintext password logging (2019 disclosure, €91M fine 2024)

### Takeaway
Internal Facebook applications had logged user passwords in plaintext since about 2012. Hundreds of millions of passwords were reportedly searchable by employees. The Irish DPC fined Meta €91M on 27 Sep 2024. Lesson: never log request bodies or secrets, and scrub logs automatically.

### Cited Findings
- **Date/scale:** KrebsOnSecurity reported on 21 Mar 2019 that 200–600M users' passwords were stored in plain text. They were searchable by more than 20,000 employees. Logs dated back to 2012, and about 2,000 engineers made about 9M internal queries that touched the data (insider estimate) — [KrebsOnSecurity, 21 Mar 2019](https://krebsonsecurity.com/2019/03/facebook-stored-hundreds-of-millions-of-user-passwords-in-plain-text-for-years/)
- **Root cause:** Applications built by employees logged unencrypted passwords to internal servers. Engineers found the problem in January 2019 during a code review. Facebook said it found no evidence of abuse — [KrebsOnSecurity](https://krebsonsecurity.com/2019/03/facebook-stored-hundreds-of-millions-of-user-passwords-in-plain-text-for-years/); [Engadget](https://www.engadget.com/2019-03-21-facebook-user-passwords-plain-text.html)
- **Fine:** The DPC announced a €91M fine on 27 Sep 2024 (decision adopted 26 Sep 2024). It had €75M for violating GDPR Arts. 5(1)(f) and 32(1) (security), €8M for failing to notify the breach (Art. 33(1)), and €8M for failing to document it (Art. 33(5)), plus a reprimand. Deputy Commissioner Graham Doyle said "it is widely accepted that user passwords should not be stored in plaintext" — [Irish DPC press release](https://www.dataprotection.ie/en/news-media/press-releases/DPC-announces-91-million-fine-of-Meta); [DPC decision page](https://dataprotection.ie/en/dpc-guidance/decisions/inquiry-meta-platforms-ireland-limited-september-2024); [TechCrunch](https://techcrunch.com/2024/09/27/meta-fined-101-5m-for-2019-breach-that-exposed-hundreds-of-millions-of-facebook-passwords)

### Inferences
- Part of the fine was for failing to notify and document the breach, not only for the security flaw. A breach does not need an outside attacker: an internal exposure can still be a reportable personal-data breach.
- Small-dev lesson: configure loggers to redact fields named password, token or secret. Don't log full HTTP request bodies, and limit who can read production logs.

### Gaps
- Meta's own 2019 statement ("Keeping Passwords Secure") was not fetched. Krebs's 20,000-employee figure comes from an anonymous insider, not Facebook.
- Whether Meta appealed the €91M decision was not found.

## Facebook 533M phone number scrape (2018–2019 scraping, 2021 leak, €265M fine)

### Takeaway
Between May 2018 and September 2019, attackers abused Facebook's contact-importer and search features to match phone numbers to profiles. The data on about 533M users from 106 countries was posted free in April 2021. The DPC fined Meta €265M in November 2022 under GDPR Article 25 (data protection by design and by default). Lesson: lookup features that let anyone check "does this phone or email exist?" need rate limiting and abuse detection.

### Cited Findings
- **Root cause (Meta's account):** "Malicious actors obtained this data not through hacking our systems but by scraping it from our platform prior to September 2019." Meta said it "made changes to the contact importer" in 2019 — [Meta Newsroom, 6 Apr 2021](https://about.fb.com/news/2021/04/facts-on-news-reports-about-facebook-data/)
- **Scale/data:** Over 533M users from 106 countries. The data included phone numbers, Facebook IDs, names, locations, birthdates, bios and some emails. Meta said there were no financial details, health data or passwords — [Snopes](https://www.snopes.com/fact-check/facebook-data-breach/); [Meta](https://about.fb.com/news/2021/04/facts-on-news-reports-about-facebook-data/)
- **Fine:** On 28 Nov 2022, the DPC fined Meta €265M. Its inquiry opened on 14 Apr 2021 and covered Facebook Search, the Messenger Contact Importer and the Instagram Contact Importer for May 2018–Sep 2019. The DPC found infringements of GDPR Arts. 25(1) and 25(2) and ordered remedial action — [TechCrunch, 28 Nov 2022](https://techcrunch.com/2022/11/28/facebook-gdpr-penalty); [BleepingComputer](https://www.bleepingcomputer.com/news/security/meta-fined-265m-for-not-protecting-facebook-users-data-from-scrapers/); [The Register](https://www.theregister.com/2022/11/28/ireland_fines_meta/)
- Snopes reported that Meta did not plan to notify affected users individually — [Snopes](https://www.snopes.com/fact-check/facebook-data-breach/)

### Inferences
- Regulators treat "scraping that a feature makes possible" as a design failure, even when no system was "hacked." Calling it scraping rather than a breach did not avoid a large fine.

### Gaps
- No exact count of how many phone numbers were enumerated per attacker per day.

## Twitter July 2020 phone spear-phishing / internal admin tool abuse

### Takeaway
On 15 Jul 2020, attackers phoned Twitter employees pretending to be IT staff and talked about VPN problems. They got credentials from four employees and used internal account-management tools to take over celebrity accounts (Obama, Musk, Bezos, Kim Kardashian) for a "double your bitcoin" scam. The scam took in about $118K. NYDFS found Twitter had no CISO, weak access controls and weak monitoring. Lesson: use phishing-resistant MFA, least-privilege admin tools, and monitoring of admin actions.

### Cited Findings
- **Date/method:** Starting 14 Jul 2020, the hackers called employees claiming to respond to a reported VPN problem. They tricked four employees into giving their credentials. The report says the attack used "no malware, no exploits, and no backdoors" — [NYDFS press release, 14 Oct 2020](https://www.dfs.ny.gov/reports_and_publications/press_releases/pr202010141); [TechCrunch](https://techcrunch.com/2020/10/14/twitter-hack-probe-leads-to-call-for-cybersecurity-rules-for-social-media-giants/); [TechTarget](https://searchsecurity.techtarget.com/news/252490684/Twitter-hackers-posed-as-IT-staff-used-VPN-issues-as-a-lure)
- **Scale/impact:** Over $118,000 in bitcoin was stolen from consumers. Regulated crypto firms (Coinbase, Square, Gemini, Bitstamp) blocked more than 6,000 attempted transfers worth about $1.5M — [NYDFS press release](https://www.dfs.ny.gov/reports_and_publications/press_releases/pr202010141); [Dark Reading](https://www.darkreading.com/threat-intelligence/twitter-hack-analysis-drives-calls-for-greater-security-regulation/d/d-id/1339193)
- **Failures:** At the time of the attack, Twitter had no CISO and lacked adequate access controls, identity management and security monitoring. It made no significant compensating controls after the move to remote work in March 2020 — [NYDFS press release](https://www.dfs.ny.gov/reports_and_publications/press_releases/pr202010141); [Hinshaw summary](https://www.hinshawlaw.com/en/insights/blogs/consumer-crossroads-where-financial-services-and-litigation-intersect/nys-dfs-publishes-its-investigative-report-of-the-twitter-hack-of-july-2020)
- **Recommendation:** NYDFS urged that the largest social media companies be designated systemically important and regulated for cybersecurity — [NYDFS](https://www.dfs.ny.gov/reports_and_publications/press_releases/pr202010141)

### Inferences
- MFA based on codes a person can read out or type into a fake page does not stop a live social engineer. Hardware security keys (FIDO2/WebAuthn) are bound to the real domain and would have blocked credential replay.
- If a few support staff can change any account's email or 2FA settings, one stolen login can take over every account. Use role scoping, two-person approval for high-risk changes, and alerts on admin actions involving high-profile accounts.

### Gaps
- Twitter's own figures (130 accounts targeted, 45 tweeted from, 36 DM inboxes accessed, 7 data downloads) and the arrests (including a 17-year-old Florida teen; 3 charged, 31 Jul 2020) come from memory and need citations from Twitter's blog and DOJ.
- The full NYDFS PDF report was not fetched (the HTML link returned 404). Figures come from the press release and secondary summaries.

## Twitter 2018 passwords in logs, and Twitter 2022 API vulnerability (5.4M accounts)

### Takeaway
In May 2018, a bug wrote passwords to an internal log before hashing, and Twitter asked all of its 330M+ users to change their passwords. In 2022, an API flaw introduced in June 2021 let anyone submit an email or phone number and get back the matching account. It was reported via bug bounty in January 2022 and patched, but had already been exploited to build a 5.4M-account dataset that was sold. Lessons: redact secrets before logging, and make lookup endpoints reveal nothing and enforce rate limits.

### Cited Findings
- **2018 log bug:** Twitter disclosed on 3 May 2018 that "due to a bug, passwords were written to an internal log before completing the hashing process." It urged all of its 300M+ users to change their passwords and said it found no evidence of misuse. It did not say how many passwords were logged or how many staff had access — [KrebsOnSecurity, 3 May 2018](https://krebsonsecurity.com/2018/05/twitter-to-all-users-change-your-password-now/); [TechCrunch](https://techcrunch.com/2018/05/03/twitter-password-bug/)
- **2022 API flaw:** The flaw came from a June 2021 code update. It was reported via HackerOne in January 2022 and fixed. Twitter confirmed in August 2022 that a bad actor had exploited it before the fix. The data was offered for sale (reportedly $30,000). The bounty was reportedly $5,040 or $6,000 (sources conflict). No passwords were exposed — [TechCrunch, 5 Aug 2022](https://techcrunch.com/2022/08/05/twitter-zero-day-vulnerability-millions/); [BankInfoSecurity](https://www.bankinfosecurity.com/twitter-confirms-zero-day-bug-that-exposed-54m-accounts-a-19732); [PurpleSec](https://purplesec.us/security-insights/twitter-zero-day/)
- The 5.4M figure comes from the seller's listing and could not be independently verified — [BankInfoSecurity](https://www.bankinfosecurity.com/twitter-confirms-zero-day-bug-that-exposed-54m-accounts-a-19732)

### Inferences
- The 2022 flaw follows the same pattern as Facebook's contact importer and Snapchat's Find Friends: an endpoint that confirms whether an email or phone exists becomes a mass de-anonymization tool when there is no rate limiting. Fixing a bug doesn't fix past exploitation, so you need logs that let you check whether it was abused before the fix.

### Gaps
- No primary Twitter post for the 2022 incident was fetched. The EU DPC also opened an inquiry into the 2022 leak, and its outcome was not researched.
- A later, larger dataset (about 200M emails, January 2023) tied to the same bug was not verified here.

## Snapchat 2014 "Find Friends" API leak and 2016 payroll phishing

### Takeaway
Researchers warned Snapchat in August 2013 that its Find Friends API could match phone numbers to usernames in bulk with no rate limit. On about 31 Dec 2013 to 1 Jan 2014, "SnapchatDB" published 4.6M usernames and phone numbers. Separately, in February 2016, an employee answered an email that impersonated CEO Evan Spiegel and sent employee payroll data. Lessons: act on vulnerability reports, rate-limit APIs, and verify unusual data requests through a second channel.

### Cited Findings
- **2014:** Gibson Security privately reported a Find Friends logic flaw allowing bulk phone-number matching because there was no rate limiting (August 2013). SnapchatDB published 4.6M usernames, approximate locations and phone numbers, mostly from the US — [Huntress threat library](https://www.huntress.com/threat-library/data-breach/snapchat-data-breach); [McAfee](https://www.mcafee.com/blogs/consumer/consumer-threat-reports/snapchat-hacked-4-6m-phone-numbers-leaked); [Have I Been Pwned](https://haveibeenpwned.com/breach/Snapchat)
- Snapchat called it feature abuse: an attacker could "upload a large number of random phone numbers and match them with Snapchat usernames." It released an update adding rate limits and an opt-out from Find Friends — [BetaNews, 3 Jan 2014](https://betanews.com/2014/01/03/snapchat-blames-feature-abuse-for-phone-number-and-username-leak-issues-no-apology/); [Huntress](https://www.huntress.com/threat-library/data-breach/snapchat-data-breach)
- Gibson Security said the exploit still worked "with minor fixes" — [Bitdefender HotForSecurity](https://www.bitdefender.com/en-us/blog/hotforsecurity/snapchat-points-fingers-at-gibson-security-for-helping-hackers)
- **2016:** In late February 2016, an email spoofing CEO Evan Spiegel requested payroll information. An employee complied, exposing current and former employees' data. Snapchat said "it's with real remorse — and embarrassment — that one of our employees fell for a phishing scam" — [KnowBe4](https://blog.knowbe4.com/snapchat-employee-fell-for-w-2-phishing-scam); [IT Pro](https://www.itpro.com/security/26134/snapchat-employee-data-lost-in-phishing-attack)

### Inferences
- The researchers warned Snapchat about four months before the leak, so it could have been prevented. Respond quickly to vulnerability disclosures and publish a security contact (security.txt).
- CEO-fraud and W-2 phishing beat technical controls. Use a policy that any bulk personal-data request needs verbal or in-person confirmation.

### Gaps
- The FTC's 2014 settlement with Snapchat (mainly about misleading claims that snaps disappear, but it also mentioned Find Friends security) was not verified from an FTC primary source in this pass. One summary claims 20 years of monitoring.

## Reddit 2018 SMS-2FA interception and 2023 employee phishing

### Takeaway
In June 2018, attackers intercepted SMS 2FA codes for Reddit employees and stole a 2005–2007 database backup containing salted, hashed passwords. Reddit then moved staff to token-based 2FA. In February 2023, a fake intranet login page captured an employee's password and one-time code, giving access to internal documents, code and dashboards. The employee self-reported quickly, which limited the damage. Lesson: SMS and code-based 2FA can be phished. Use hardware keys and a blameless reporting culture.

### Cited Findings
- **2018:** The intrusion ran 14–18 June 2018 and was discovered 19 June. It was disclosed 1 Aug 2018. The attacker used SMS intercept against several employees' phone numbers to defeat 2FA. Stolen data included a complete 2007 database backup (accounts from 2005 to May 2007, with salted and hashed passwords), email digests from June 2018, and source code and configuration files — [The Register, 1 Aug 2018](https://www.theregister.com/2018/08/01/reddit_hacked_sms_2fa/); [BleepingComputer](https://www.bleepingcomputer.com/news/security/reddit-announces-security-breach-after-hackers-bypassed-staffs-2fa/); [CSO Online](https://www.csoonline.com/article/3293904/reddit-discloses-hack-says-sms-intercept-allowed-attackers-to-skirt-2fa-protections.html)
- **2018 response:** Reddit moved employees from SMS 2FA to token-based 2FA and urged users to do the same — [Infosecurity Magazine](https://infosecurity-magazine.com/news/reddit-breached-after-sms-2fa-fail); [WeLiveSecurity](https://www.welivesecurity.com/2018/08/02/reddit-reveals-breach-staffs-2fa/)
- **2023:** A phishing campaign hit late on 5 Feb 2023 and was disclosed 9 Feb by CTO Christopher Slowe. A site mimicking the intranet captured credentials and 2FA codes. The attacker accessed internal docs, code, dashboards and business systems, plus limited contact info for employees and advertisers. Reddit said there was no evidence user passwords or production systems were affected. The employee self-reported and was not punished — [Malwarebytes](https://www.malwarebytes.com/blog/news/2023/02/reddit-systems-compromised-by-phish-attack-heres-what-you-need-to-do-next); [The Register, 10 Feb 2023](https://www.theregister.com/2023/02/10/reddit_security_incident/); [BleepingComputer](https://www.bleepingcomputer.com/news/security/hackers-breach-reddit-to-steal-source-code-and-internal-data/); [Sophos](https://www.sophos.com/en-us/blog/reddit-admits-it-was-hacked-and-data-stolen-says-dont-panic)

### Inferences
- Moving from SMS to app-based TOTP codes (2018) still left Reddit open to real-time phishing proxies (2023). Only origin-bound authenticators (FIDO2 security keys or passkeys) resist both attacks.
- Fast self-reporting turned a possible major breach into a contained one. A no-blame reporting culture is itself a security control.

### Gaps
- Reddit's original posts ("We had a security incident," 2018 and 2023) were not fetched directly. Facts come from news coverage quoting them.

## Discord 2023 support-agent compromise and 2025 third-party customer-support vendor breach

### Takeaway
Both Discord incidents came through outsourced customer support, not Discord's core systems. In March 2023, a contracted support agent's account was compromised, exposing their ticket queue (emails, messages, attachments). In September 2025, a support vendor's systems were breached, exposing names, emails, partial billing data and about 70,000 government ID photos that users had submitted for age-verification appeals. Lessons: vendor risk is your risk, and don't collect or keep sensitive documents you don't need.

### Cited Findings
- **2023:** Detected 29 Mar 2023 and disclosed to users around 12 May 2023. A third-party support agent's account was compromised, exposing user email addresses, messages with Discord support and ticket attachments. Discord deactivated the account and ran malware checks on the agent's machine — [BleepingComputer](https://www.bleepingcomputer.com/news/security/discord-discloses-data-breach-after-support-agent-got-hacked/); [SiliconANGLE, 15 May 2023](https://siliconangle.com/2023/05/15/discord-suffers-data-breach-third-party-agent-compromised); [SecurityWeek](https://www.securityweek.com/discord-informs-users-of-data-breach-involving-customer-support-provider/)
- **2025 date/scale:** The breach occurred 20 Sep 2025 and Discord disclosed it 3 Oct 2025. About 70,000 users may have had government-ID photos exposed, which the vendor used to review age-related appeals. Other data included names, usernames, emails, limited billing info (payment type, last 4 card digits, purchase history), IP addresses and support messages — [Discord press release](https://discord.com/press-releases/update-on-security-incident-involving-third-party-customer-service); [TechCrunch, 9 Oct 2025](https://techcrunch.com/2025/10/09/discord-suffers-data-breach-impacting-at-least-70000-users); [Malwarebytes](https://www.malwarebytes.com/blog/news/2025/10/discord-warns-users-after-data-stolen-in-third-party-breach)
- **2025 vendor dispute:** Discord named 5CA as the vendor. 5CA denied that its systems were hacked or that it handled Discord IDs, and suggested human error. The extortion group Scattered Lapsus$ Hunters claimed 1.6 TB stolen and higher numbers — [Bitdefender](https://www.bitdefender.com/en-us/blog/hotforsecurity/70-000-discord-users-photos-id); [Fox News](https://www.foxnews.com/tech/discord-confirms-vendor-breach-exposed-user-ids-ransom-plot.print)
- **2025 response:** Discord revoked the vendor's access, notified law enforcement and data protection authorities, stopped working with the vendor and refused to pay the ransom. It warned users that it only emails from noreply@discord.com and never calls — [Discord press release](https://discord.com/press-releases/update-on-security-incident-involving-third-party-customer-service)

### Inferences
- New age-verification laws (such as the UK Online Safety Act) push platforms to collect ID images. That creates a new store of highly sensitive data and a new target. Small developers should prefer verification providers that don't keep images, and should delete documents after the check is done.
- Support staff can read sensitive data at scale. Apply least privilege, MFA and access logging to vendor accounts too.

### Gaps
- The 2025 attack method (for example, a compromised Zendesk instance or agent account) is disputed between Discord and 5CA and was not settled in the sources.

## TikTok vulnerabilities (Check Point 2020, Microsoft 2022) and 2024 DM zero-click takeovers

### Takeaway
Researchers found several TikTok account-takeover chains: SMS link spoofing and XSS via deep links (Check Point, 2020), and a WebView deep-link verification bypass (Microsoft, CVE-2022-28799) that allowed one-click hijacking. In June 2024, attackers used a zero-day in direct messages to take over a small number of high-profile accounts, including CNN's. Lessons: validate deep links and URLs strictly, and treat any user-supplied content rendered in the app as hostile.

### Cited Findings
- **Check Point 2020:** Research titled "Tik or Tok? Is TikTok secure enough?" showed that an attacker could make TikTok send an SMS with an attacker-chosen link to any number. It also showed deep-link abuse and XSS/open-redirect bugs that could run actions in a victim's session — [Check Point Research](https://research.checkpoint.com/2020/tik-or-tok-is-tiktok-secure-enough/)
- **Microsoft 2022:** Microsoft reported a deep-link handling flaw in the TikTok Android app (CVE-2022-28799) in February 2022. It let attackers bypass deep-link verification and load arbitrary URLs into the app's WebView, which had JavaScript bridges, enabling one-click account hijacking. Versions 23.7.3 and earlier were affected. TikTok patched it quickly, and Microsoft found no evidence of in-the-wild exploitation — [Microsoft Security Blog, 31 Aug 2022](https://microsoft.com/security/blog/2022/08/31/vulnerability-in-tiktok-android-app-could-lead-to-one-click-account-hijacking); [TechTarget](https://www.techtarget.com/cybersecurity/news/252524495/Microsoft-discloses-high-severity-TikTok-vulnerability)
- **2024 DM takeovers:** In early June 2024, attackers exploited a zero-day in TikTok's DM feature. Merely opening a malicious DM was enough, with no link click needed. CNN's account was confirmed compromised. Early reports about Paris Hilton were later called "inaccurate" by TikTok's spokesperson, and BleepingComputer removed her from its list. TikTok said a "very small number" of accounts were affected, that it worked with account owners to restore access, and that it took measures to stop the attack — [Axios, 7 Jun 2024](https://www.axios.com/2024/06/07/tiktok-malware-account-takeovers-cnn); [The Register, 5 Jun 2024](https://www.theregister.com/2024/06/05/tiktok_confirms_cnn_accounts_hijacked); [BleepingComputer](https://www.bleepingcomputer.com/news/security/tiktok-fixes-zero-day-bug-used-to-hijack-high-profile-accounts/); [Security Affairs](https://securityaffairs.com/164158/hacking/tiktok-accounts-hacked-via-dms.html)

### Inferences
- These issues show that anything rendering untrusted content (messages, links, web views) is attack surface. For a website: sanitize user-generated HTML, use a Content Security Policy, and validate redirect targets against an allowlist.

### Gaps
- TikTok published no technical details of the 2024 DM bug, so its root cause is unknown.
- The exact Check Point disclosure date (reported publicly around January 2020) was not confirmed from the fetched results.

## Significant 2025–2026 incidents at these platforms

### Takeaway
The best-confirmed 2025 incident is Discord's vendor breach (covered above). In January 2026, a wave of unrequested Instagram password-reset emails coincided with a reported dataset of about 17.5M Instagram records. Meta denied a breach and said it had "fixed an issue that allowed an external party to request password reset emails for some Instagram users." Many other 2026 "mega-leak" claims (TikTok, Discord) are unverified or were shown to be fake.

### Cited Findings
- **Instagram, Jan 2026:** Malwarebytes reported a dataset of 17.5M Instagram accounts (usernames, emails, phones, some addresses) appearing about 7 Jan 2026. Researchers later said it seemed to combine older scraped data. Meta said: "We fixed an issue that allowed an external party to request password reset emails for some Instagram users… there was no breach of our systems." — [Malwarebytes](https://www.malwarebytes.com/blog/news/2026/01/received-an-instagram-password-reset-email-heres-what-you-need-to-know); [TechCrunch, 11 Jan 2026](https://techcrunch.com/2026/01/11/instagram-says-theres-been-no-breach-despite-password-reset-requests); [SecurityWeek](https://www.securityweek.com/instagram-fixes-password-reset-vulnerability-amid-user-data-leak/)
- Have I Been Pwned loaded a dataset of 17M+ rows with 6.2M unique email addresses. It said the scraped data seemed unrelated to the reset-email wave and found no evidence that passwords were exposed — [SecurityWeek](https://www.securityweek.com/instagram-fixes-password-reset-vulnerability-amid-user-data-leak/); [Engadget](https://engadget.com/cybersecurity/instagram-says-accounts-are-secure-after-wave-of-suspicious-password-reset-requests-192105188.html)
- Security Boulevard framed the Instagram case as an API-scraping problem where "public" data becomes a breach — [Security Boulevard, Mar 2026](https://securityboulevard.com/2026/03/the-instagram-api-scraping-crisis-when-public-data-becomes-a-17-5-million-user-breach/)
- Other 2026 claims (a claimed 2.4B-record TikTok leak; a claimed Discord 10M leak) appeared only in low-quality sources, and the Discord claim was reported to be fake. I found no confirmed 2026 breaches at X, Reddit or Snapchat — [aggregator search results; low reliability](https://www.cybersecurity-insiders.com/heres-the-truth-about-instagram-data-breach-2026/)

### Inferences
- The Instagram episode repeats the 2018–2022 pattern: an API that is too open (password-reset triggering or profile enumeration) leads to scraped datasets. Attackers then use the publicity to send phishing ("reset your password" emails). Users should be taught to reset passwords only inside the app.

### Gaps
- No primary regulator action on the 2026 Instagram dataset was found as of this research.
- X (Twitter) 2025 claims of a 2.8B-record leak were not researched, so their status is unknown.
- Coverage of 2026 events after mid-year is thin, so later 2026 incidents may be missing.

## Cross-cutting lessons for a small website developer

### Takeaway
The same six patterns repeat across platforms: (1) staff phishing that beats SMS or code-based MFA, (2) over-powered internal or admin tools, (3) lookup APIs without rate limits, (4) secrets in logs or weak password hashing, (5) third-party vendors holding sensitive data, and (6) slow or incomplete disclosure, which regulators now fine separately.

### Cited Findings
- **Phishing-resistant MFA:** SMS 2FA was intercepted at Reddit in 2018. Phone phishing got credentials at Twitter in 2020. A phishing page captured 2FA codes at Reddit in 2023. Commentators noted that FIDO2 or hardware keys would have stopped the 2023 attack — [The Register 2018](https://www.theregister.com/2018/08/01/reddit_hacked_sms_2fa/); [NYDFS](https://www.dfs.ny.gov/reports_and_publications/press_releases/pr202010141); [Malwarebytes 2023](https://www.malwarebytes.com/blog/news/2023/02/reddit-systems-compromised-by-phish-attack-heres-what-you-need-to-do-next)
- **Least-privilege admin tools and monitoring:** NYDFS cited inadequate access controls, identity management and monitoring at Twitter — [NYDFS](https://www.dfs.ny.gov/reports_and_publications/press_releases/pr202010141)
- **Rate limiting and anti-enumeration:** Snapchat 2014 (no rate limiting on Find Friends), Facebook 2018–2019 (contact importer, fined under GDPR Art. 25), Twitter 2022 (email/phone-to-account lookup) — [Huntress](https://www.huntress.com/threat-library/data-breach/snapchat-data-breach); [TechCrunch 2022](https://techcrunch.com/2022/11/28/facebook-gdpr-penalty); [TechCrunch 2022](https://techcrunch.com/2022/08/05/twitter-zero-day-vulnerability-millions/)
- **Never log secrets; hash properly:** Twitter 2018 and Facebook 2019 logged plaintext passwords (€91M fine). LinkedIn 2012 used unsalted SHA-1 — [KrebsOnSecurity 2018](https://krebsonsecurity.com/2018/05/twitter-to-all-users-change-your-password-now/); [DPC](https://www.dataprotection.ie/en/news-media/press-releases/DPC-announces-91-million-fine-of-Meta); [Engadget](https://www.engadget.com/2016/05/19/linkedin-hack-password/)
- **Vendor risk:** Discord 2023 and 2025 both came through outsourced support — [Discord](https://discord.com/press-releases/update-on-security-incident-involving-third-party-customer-service); [BleepingComputer](https://www.bleepingcomputer.com/news/security/discord-discloses-data-breach-after-support-agent-got-hacked/)
- **Disclosure duty:** €16M of Meta's €91M fine was for failing to notify and document the breach (Art. 33) — [DPC](https://www.dataprotection.ie/en/news-media/press-releases/DPC-announces-91-million-fine-of-Meta)

### Inferences
- Practical checklist for a small site:
  - Use bcrypt or Argon2 through your framework.
  - Use passkeys or security keys for admin logins.
  - Give admin panels role-based permissions and audit logs.
  - Rate-limit login, password-reset and "find user" endpoints, and return the same response whether an account exists or not.
  - Redact secrets in logs.
  - Minimize stored personal data, especially IDs.
  - Review what vendors can access.
  - Publish a security contact and respond to reports.
  - Have a breach-notification plan (GDPR: 72 hours to notify the regulator).
- Several of the biggest incidents involved no sophisticated hacking (Twitter 2020: "no malware, no exploits, no backdoors"). Basic hygiene prevents most of the damage.

### Gaps
- The GDPR 72-hour notification rule (Art. 33) is stated from general knowledge. It was not cited from a source fetched in this pass.
