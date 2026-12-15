# How Major Social Media Platforms Protect User Accounts and Logins

Research date: 8 Dec 2026. Scope: Meta (Facebook/Instagram/WhatsApp/Messenger), X/Twitter, TikTok, Google/YouTube, Discord, Reddit, LinkedIn, Snapchat, plus lessons for a small website. Each item says when it applies. Items marked "(dated)" describe a past state that may have changed.

## 1. Which MFA methods each platform offers, adoption data, and moves away from SMS 2FA

### Takeaway
Every platform covered offers an authenticator-app (TOTP) second factor. Most also offer SMS, and the larger ones add security keys or passkeys. Published adoption numbers are low: X/Twitter reported only about 2.3–2.6% of active accounts using 2FA in 2020–2021. The biggest improvement came from Google turning 2SV on by default. X restricted SMS 2FA to paying subscribers in 2023. Its stated reason was abuse, but security commentators questioned whether the change helped security.

### Cited Findings
**Platform-by-platform MFA methods**
- **Meta (Facebook, Instagram, Messenger, Threads):** Meta's help center says Security Checkup helps users "set up a passkey, turn on login alerts, review where you're logged in, create a stronger password and keep your contact info up to date." — [Meta Help: Privacy and security features](https://www.meta.com/help/meta-account/553000504008092/?ref=gtm)
- **X/Twitter:** offers SMS (paid subscribers only since March 2023), an authenticator app and a security key. Twitter "encourage[d] non-Twitter Blue subscribers to consider using an authentication app or security key method instead." — [Twitter blog, Feb 2023](https://blog.Twitter.com/en_us/topics/product/2023/an-update-on-two-factor-authentication-using-sms-on-twitter); [NPR](https://www.npr.org/2023/02/18/1158134620/twitter-blue-two-factor-authentication-2fa)
- **Discord:** offers TOTP, SMS, backup codes and WebAuthn security keys/biometrics. In late 2023, Discord gave all users security-key support (Windows Hello, Face ID/Touch ID or hardware keys) and kept the older methods. — [Discord engineering blog: How Discord Modernized MFA with WebAuthn](https://discord.com/blog/how-discord-modernized-mfa-with-webauthn); [BleepingComputer](https://www.bleepingcomputer.com/news/security/discord-adds-security-key-support-for-all-users-to-enhance-security/)
- **Snapchat:** offers 2FA by SMS or authenticator app, and the official help covers both. It warns that authenticator-app users may lose access if they change phones or factory-reset. — [Snapchat Help: SMS 2FA](https://help.snapchat.com/hc/en-us/articles/7012304106644-How-do-I-set-up-Two-Factor-Authentication-2FA-on-Snapchat-with-SMS); [Snapchat Help: authenticator app](https://help.snapchat.com/hc/en-us/articles/7012345351700-How-do-I-set-up-Two-Factor-Authentication-2FA-on-Snapchat-with-an-authentication-app)
- **LinkedIn:** offers two-step verification by SMS or authenticator app and "recommends the authenticator app as the preferred" method. — [LinkedIn Help: Turn two-step verification on and off](https://www.linkedin.com/help/linkedin/answer/a1381088/turn-two-step-verification-on-and-off); [LinkedIn Help: Authenticator app overview](https://www.linkedin.com/help/linkedin/answer/a1354987)
- **Reddit:** third-party guides say Reddit's 2FA uses an authenticator app (TOTP) with backup codes and has no SMS option. I did not retrieve Reddit's own help page, so treat this as unverified. — [FirstOrder guide](https://authenticator.firstorder.ai/guides/reddit.com); [PanicVault guide (2026)](https://www.panicvault.org/two-factor-authentication/setup-2fa-reddit/)
- **Google/YouTube:** offers 2-Step Verification by SMS, app OTP, prompts and security keys, and passkeys are the default (see Section 2). — [Google blog: Passwordless by default](https://blog.google/technology/safety-security/passkeys-default-google-accounts/)

**Adoption data**
- **Twitter (dated, 2020):** for July–Dec 2020, about 2.3% of active accounts had at least one 2FA method enabled. Among those accounts, 79.6% used SMS, 30.9% an authenticator app and 0.5% security keys. The percentages overlap because accounts can enable more than one method. Twitter wrote: "Overall 2FA adoption remains relatively low, which is an unfortunate challenge across the industry." — [BleepingComputer](https://www.bleepingcomputer.com/news/security/twitter-reveals-surprisingly-low-two-factor-auth-2fa-adoption-rate/?web_view=true); [WeLiveSecurity](https://welivesecurity.com/2021/07/28/twitter-users-low-2fa-implementation-report)
- **Twitter (dated, 2021):** the transparency report for July–Dec 2021 put 2FA adoption at 2.6% of accounts. — [ITPro](https://www.itpro.com/marketing-comms/social-media/368696/twitter-reports-largest-ever-data-requests-new-transparency-report)
- **Google (dated, 2022):** more than 150 million users were auto-enrolled in 2SV, including more than 2 million YouTube creators. Google said account compromises among auto-enrolled users fell by 50%. — [ITPro](https://www.itpro.com/security/two-factor-authentication-2fa/362200/google-claims-default-2fa-reduced-account-breaches-by); [Dark Reading](https://www.darkreading.com/cyberattacks-data-breaches/google-cuts-account-compromises-in-half-with-simple-change)
- **Google (dated, 2019 study with NYU and UC San Diego):** an SMS code sent to a recovery phone blocked 100% of automated bots, 96% of bulk phishing and 76% of targeted attacks. On-device prompts did better, and security keys blocked 100% of all three attack types. In one experiment, 38% of users did not have their phone when challenged, which is why Google does not make challenges mandatory. — [Google Security Blog, May 2019](https://security.googleblog.com/2019/05/new-research-how-effective-is-basic.html)

**Moves to drop or limit SMS 2FA**
- **X/Twitter, 2023:** on 17 Feb 2023, Twitter stopped new SMS-2FA enrollments for anyone not on Twitter Blue. Non-subscribers lost SMS 2FA after 20 March 2023. Twitter cited abuse by "bad actors" as the reason. — [Twitter blog](https://blog.Twitter.com/en_us/topics/product/2023/an-update-on-two-factor-authentication-using-sms-on-twitter). TechRadar gave a 30 March date in one passage, but most sources say 20 March. — [TechRadar](https://techradar.com/news/twitter-makes-sms-two-factor-authentication-exclusive-to-twitter-blue-users)
- Critics, including Sophos, argued the change made security a paid feature and that removing a factor would leave many users with no 2FA at all. — [Sophos](https://www.sophos.com/en-us/blog/twitter-tells-users-pay-up-if-you-want-to-keep-using-insecure-2fa); [Engadget](https://www.engadget.com/twitter-text-based-two-factor-authentication-paid-feature-075852904.html)
- **X/Twitter, 2025:** X told users to re-enroll security keys and passkeys by 10 Nov 2025, because they were tied to the twitter.com domain and X was retiring it. Accounts that did not re-enroll would be locked until they re-enrolled, switched to another 2FA method or turned 2FA off. X said the change was not prompted by a security concern, and authenticator apps were unaffected. — [TechCrunch](https://techcrunch.com/2025/10/27/psa-re-register-your-hardware-2fa-key-for-x-before-nov-10-to-avoid-getting-locked-out); [The Hacker News](https://thehackernews.com/2025/10/x-warns-users-with-security-keys-to-re.html)
- **NIST SP 800-63B-4:** NIST classes SMS/phone (PSTN) out-of-band verification as "restricted," and verifiers should check risk signals such as SIM changes or number porting before using it. — [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html)

### Inferences
- Voluntary 2FA adoption stays in the low single digits when it is opt-in, as Twitter's 2.3–2.6% shows. Defaults (Google's auto-enrollment) and passkey prompts move the numbers far more than advice does.
- The industry is moving away from SMS: authenticator apps are preferred, and phishing-resistant keys or passkeys are the best option. SMS is still far better than no second factor, according to Google's 2019 data.
- X's 2025 re-enrollment shows that WebAuthn credentials are bound to a domain. That is the reason they resist phishing, but it also means a domain change requires re-enrollment.

### Gaps
- I found no current (2024–2026) 2FA adoption figures from X, Meta, TikTok, Discord, Reddit, Snapchat or LinkedIn. Twitter's figures stop at 2021.
- I did not retrieve TikTok's official 2FA method list. Its help center was not fetched, though it is widely reported to support SMS, email and an authenticator app.
- I did not confirm whether X still offers SMS 2FA to Premium subscribers in 2026.
- I did not confirm Reddit's 2FA methods from Reddit's own help center.

## 2. Passkey rollout: which platforms support passkeys, and since when

### Takeaway
Google made passkeys the default for personal accounts in Oct 2023 and is the clear leader, with more than 400 million accounts using them by May 2024. TikTok added iOS passkeys in July 2023, WhatsApp in Oct 2023 (Android) and Apr 2024 (iOS), and X in 2024 (iOS in Jan/Apr, Android in Aug). Facebook and Messenger added passkeys in June 2025. LinkedIn, Snapchat and Discord support passkeys or security keys to varying degrees, but I could not confirm official launch dates for them.

### Cited Findings
- **Google:** passkeys became "the default authentication method for all Google Account holders" in Oct 2023, and users can opt out. — [Google blog](https://blog.google/technology/safety-security/passkeys-default-google-accounts/); [TechCrunch](https://techcrunch.com/2023/10/10/google-makes-passkeys-the-default-sign-in-method-for-all-users/)
- **Google (May 2024):** passkeys had been used more than 1 billion times across more than 400 million Google Accounts, and they now exceed SMS and app OTPs as a sign-in method. Google says 64% of users find passkeys easier and that sign-in is 40% faster. These are Google's own figures and have not been independently verified. — [Google Security Blog, May 2024](https://security.googleblog.com/2024/05/passkeys-on-your-phone-computer-and-security-keys.html); [ZDNet](https://www.zdnet.com.au/article/two-years-in-google-says-passkeys-now-protect-more-than-400-million-accounts/)
- **TikTok:** launched iOS passkeys in July 2023 in Asia, Africa, Australia and South America, and joined the FIDO Alliance at the same time. Android was not included at launch. — [TechCrunch](https://techcrunch.com/2023/07/18/tiktok-introduces-passkey-support-for-ios-devices); [MacRumors](https://www.macrumors.com/2023/07/18/tiktok-announces-passkey-support-ios/)
- **WhatsApp (Meta):** added passkeys on Android in Oct 2023 and on iOS in Apr 2024. — [TechCrunch](https://techcrunch.com/2023/10/17/whatsapp-is-launching-passkey-support-on-android); [The Hacker News](https://thehackernews.com/2025/06/meta-adds-passkey-login-support-to.html)
- **X:** passkeys came to US iOS users in Jan 2024, all iOS users in Apr 2024 and Android in Aug 2024. Passwords remain available, and passkeys are optional. — [TechCrunch, Jan 2024](https://techcrunch.com/2024/01/23/x-adds-support-for-passkeys-on-ios-after-removing-sms-2fa-support-last-year/); [MacRumors, Apr 2024](https://www.macrumors.com/2024/04/09/x-rolls-out-passkeys-support-globally-ios/); [TechCrunch, Aug 2024](https://techcrunch.com/2024/08/15/x-begins-rolling-out-support-for-passkeys-on-android/)
- **Facebook and Messenger:** in June 2025 Meta said, "We are rolling out passkeys on Facebook, with availability on Messenger in the coming months." The launch covered iOS and Android, users manage passkeys in Accounts Center, and one passkey works across Facebook and Messenger. — [Meta Newsroom, June 2025](https://about.fb.com/news/2025/06/introducing-passkeys-facebook-easier-sign-in/)
- **Instagram:** Instagram was not part of the June 2025 Facebook announcement. Meta's current help page says passkeys can be created for Facebook, Messenger, Instagram, Threads, Horizon and Meta AI on iPhone, Android or computer, and that they "may not be available for everyone yet." I could not find an Instagram launch date. — [Meta Help: About Meta passkeys](https://www.meta.com/help/meta-account/1991801474748071/); [The Stack](https://www.thestack.technology/meta-passkey-facebook-roll-out/)
- **LinkedIn:** has an official help page on setting up passkeys for sign-in, which notes that a verification code may still be requested. In an older post, Troy Hunt observed that LinkedIn's passkey was a parallel sign-in method and did not replace the password or act as a second factor. — [LinkedIn Help: passkey](https://www.linkedin.com/help/linkedin/answer/a1621596); [Troy Hunt](https://www.troyhunt.com/passkeys-for-normal-people/)
- **Discord:** offers WebAuthn (security keys and platform biometrics) for all users since late 2023, mainly as an MFA factor. Third-party directories disagree on whether Discord also supports passwordless passkey sign-in. — [Discord blog](https://discord.com/blog/how-discord-modernized-mfa-with-webauthn); [passkeys.directory](https://passkeys.directory/)
- **Snapchat and Reddit:** third-party passkey directories list Snapchat as supported. For Reddit they conflict, with one saying "Supported: Sign In" and another "Not Supported." Snapchat's help pages mention passkeys as a stronger option than SMS. — [passkeys.io directory](https://www.passkeys.io/who-supports-passkeys); [state-of-passkeys directory](https://state-of-passkeys.io/directory); [Snapchat Help](https://help.snapchat.com/hc/en-us/articles/7012345351700-How-do-I-set-up-Two-Factor-Authentication-2FA-on-Snapchat-with-an-authentication-app)
- **How passkeys resist phishing:** WebAuthn credentials are bound to a domain, so "ONLY discord.com can request you to login with WebAuthn with your Discord credentials," and a fake site cannot use them. — [Discord blog](https://discord.com/blog/how-discord-modernized-mfa-with-webauthn)
- **NIST SP 800-63B-4 (final 2025):** syncable authenticators such as synced passkeys are allowed up to AAL2 but not at AAL3, because their keys must be exportable. — [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html)

### Inferences
- Passkeys spread across these platforms between mid-2023 and 2025. Most platforms added them alongside passwords rather than replacing passwords, so a password is often still a weak entry point.
- Rollouts usually began on iOS, then reached Android and desktop, and often started in one region.

### Gaps
- I found no official announcements with dates for passkeys at Snapchat, Reddit, LinkedIn or Discord (as a passwordless login). The evidence for those is third-party directories, which may be out of date.
- I found no 2025–2026 passkey usage numbers beyond Google's May 2024 figure.

## 3. How platforms detect suspicious logins

### Takeaway
All the major platforms use risk-based authentication. They compare device, location, IP and behaviour with the account's history and, when something looks unusual, add a challenge such as a code to the phone or email, a prompt on a known device, or a CAPTCHA. They also send login alerts and let users list and end active sessions. Meta and Google both have guided "Security Checkup" tools. Google has published the best data on how well these challenges work.

### Cited Findings
- **Google's risk-based challenges:** when a sign-in looks suspicious, for example from a new location or device, Google asks for extra proof such as an SMS code, a prompt on a known device or the phone number. Its 2019 study measured how effective each one was against bots, bulk phishing and targeted attacks (figures in Section 1). — [Google Security Blog, May 2019](https://security.googleblog.com/2019/05/new-research-how-effective-is-basic.html)
- **Meta Security Checkup:** launched in July 2015 to walk users through logging out of unused sessions, turning on login alerts and improving their password. Today it also covers passkey setup, login alerts, "where you're logged in" and contact-info updates. — [Meta Newsroom, 2015](https://about.fb.com/news/2015/07/enhancing-security-with-a-quick-checkup/); [Meta Help](https://www.meta.com/help/meta-account/553000504008092/?ref=gtm)
- **Meta login alerts:** Meta recommends keeping email and phone current "so notifications and login alerts are sent" to the right person. — [Meta: Secure your account](https://www.meta.com/actions/safety/topics/safety-basics/tools/security); [KTAR/Data Doctors](https://ktar.com/data-doctors/heres-what-you-need-to-know-about-end-of-facebook-trusted-contacts-feature)
- **Session tokens bypass login checks:** security-vendor blogs (less authoritative sources) describe how a stolen session token "hijacks your active session and bypasses your multi-factor authentication entirely." Token-stealing malware is a common way to take over Discord accounts. — [SecurityScientist](https://www.securityscientist.net/blog/12-questions-and-answers-about-discord-token/)
- **Login throttling:** NIST says limiting the rate of login attempts is "the primary defense against online attacks." Verifiers must limit failed attempts and may allow at most 100 consecutive failures before locking the authenticator. — [NIST SP 800-63B-4 Appendix A](https://pages.nist.gov/800-63-4/sp800-63b/passwords); [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html)
- **SIM-swap signals:** NIST says verifiers using SMS should check risk signals such as a recent SIM change or number port first. — [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html)

### Inferences
- MFA protects the login, but it cannot protect an already-stolen session cookie or token. That is why session lists, "log out everywhere" and short-lived or device-bound sessions matter.
- Risk-based challenges trade friction for security. Google's finding that 38% of users lacked their phone when challenged explains why platforms challenge only when something looks risky rather than on every login.

### Gaps
- I did not find detailed public engineering descriptions of the login-risk models at X, TikTok, Snapchat, Reddit or LinkedIn. Their internals are mostly undisclosed.
- I did not retrieve every platform's help page on its "active sessions" or "logged-in devices" list. Meta, Discord and Google are known to have one, while the others were not verified in this pass.

## 4. How platforms handle account recovery, and how recovery is abused

### Takeaway
Account recovery is the weakest part of social-media account security. Attackers who cannot get past the login go after the recovery flow instead, using SIM swaps, social engineering of support, phished recovery codes or abused AI support tools. Meta retired Facebook "Trusted Contacts" around 2022 and began testing video-selfie facial verification for recovery in Oct 2024. Fake "account recovery experts" who scam people who have already been hacked are a common follow-on fraud.

### Cited Findings
- **Meta video-selfie recovery (Oct 2024):** Meta began testing video-selfie verification for recovering Facebook and Instagram accounts. The system compares the selfie video with the account's profile photos, and users can upload ID instead. Meta says the facial data is deleted immediately after the comparison and that consent is requested each time. The test started in the UK, EU and South Korea, with broader rollout depending on results. — [Meta Newsroom, Oct 2024](https://about.fb.com/news/2024/10/testing-combat-scams-restore-compromised-accounts/amp/); [Meta Help: facial recognition to confirm identity](https://www.meta.com/help/policies/3701579170107659/); [Axios](https://www.axios.com/2024/10/21/facebook-facial-recognition-account-recovery)
- **Criticism of video selfies:** Malwarebytes raised concerns about deepfakes defeating the check and about making biometrics routine. — [Malwarebytes](https://www.malwarebytes.com/blog/news/2024/10/upload-a-video-selfie-to-get-your-facebook-or-instagram-account-back)
- **Facebook Trusted Contacts retired (dated, about 2022):** the feature let friends help recover a locked account and has been phased out without a stated reason. — [WTOP/Data Doctors, May 2022](https://wtop.com/tech/2022/05/data-doctors-what-to-do-about-the-end-of-facebook-trusted-contacts); [Ask Leo](https://askleo.com/facebook-trusted-contacts-is-going-away-prepare-now/)
- **Snapchat recovery codes:** signing in with a recovery code automatically turns off 2FA, and 2FA applies even to password resets. — [Snapchat Help](https://help.snapchat.com/hc/en-us/articles/7012345351700-How-do-I-set-up-Two-Factor-Authentication-2FA-on-Snapchat-with-an-authentication-app); [authenticator-2fa.com guide](https://authenticator-2fa.com/snapchat-2fa-code/)
- **Abuse of Meta's AI support:** Bitdefender reported that attackers allegedly used Meta's AI support assistant to change recovery email addresses on Instagram accounts, including high-profile ones. — [Bitdefender](https://www.bitdefender.com/en-au/blog/hotforsecurity/hackers-hack-instagram-ask-meta-ai)
- **Fake recovery services:** scammers pose as "Meta specialists" or "ethical hackers" in comments, DMs and search results and steal from victims a second time. Bitdefender advises using only official channels. — [Bitdefender](https://www.bitdefender.com/en-gb/blog/hotforsecurity/instagram-account-recovery-scams); [The Cyber Helpline](https://thecyberhelpline.com/guides/hacked-social-account-za)
- **Credential stuffing feeds recovery abuse:** harvested credentials are used "to abuse Instagram's account recovery process to take control of accounts." — [Trend Micro](https://www.trendmicro.com/vinfo/mx/security/news/cybercrime-and-digital-threats/new-bait-used-in-instagram-profile-hacking-scheme)
- **SIM swapping:** attackers trick a mobile carrier into moving the victim's number to a SIM they control, then intercept SMS codes and reset links. — [Which?](https://www.which.co.uk/news/article/why-scammers-want-access-to-your-social-media-account-aNuBO3D2kuZr); [Kaspersky](https://www.kaspersky.com/blog/how-to-protect-your-account-from-sim-swapping/53337/)
- **Scale (UK):** between Aug 2023 and Aug 2024, more than 33,600 people reported hacked social media or email accounts to Action Fraud, with about £1.4 million in losses. — [Which?](https://www.which.co.uk/news/article/why-scammers-want-access-to-your-social-media-account-aNuBO3D2kuZr)
- **Academic view:** a 2023 study of MFA recovery deployments ("We've Disabled MFA for You") examined how recovery processes can undo MFA. — [arXiv 2306.09708](https://arxiv.org/pdf/2306.09708)
- **X security-key lockout risk (2025):** users who missed the re-enrollment deadline were locked out until they fixed it, which shows that recovery design must also plan for lockouts caused by the platform itself. — [TechCrunch](https://techcrunch.com/2025/10/27/psa-re-register-your-hardware-2fa-key-for-x-before-nov-10-to-avoid-getting-locked-out)

### Inferences
- An account is only as secure as its easiest recovery path. If recovery accepts an SMS code or an argument with a support agent, phishing-resistant MFA can be bypassed.
- Recovery with no second factor (backup codes, an email link) is unavoidable. Good practice is to notify the old contact details and delay sensitive changes after a recovery.

### Gaps
- I did not confirm whether Meta's video-selfie recovery reached all users globally in 2025–2026.
- The Identity Theft Resource Center figure that social-media takeover was 35% of identity-misuse cases in 2025 appeared only second-hand ([Guard.io](https://guard.io/blog/instagram-account-hacked-recovery)), and I could not verify it.
- I found no published details of recovery flows at TikTok, Reddit or LinkedIn.

## 5. Publicly described password storage, breached-password checks and session management

### Takeaway
Facebook's layered "password onion" (described in talks around 2014–2015) wraps legacy MD5 in salted HMACs, a secret key held by a separate service, and scrypt. A 2025 paper argues that this chaining weakens it. Meta was also fined €91M in 2024 because some passwords had been logged in plaintext in internal systems, found in 2019. This shows that the hashing algorithm alone is not enough: logs and pipelines must never capture raw passwords. Current guidance from OWASP and NIST is Argon2id (or scrypt/bcrypt), checking new passwords against breached-password lists, no forced periodic resets, and session lists with "log out all devices."

### Cited Findings
- **Facebook's password onion (dated, talks around 2014–2015):** the layers are MD5, then salted HMAC-SHA1, then a secret-keyed HMAC computed by a separate crypto service, then scrypt, then salted HMAC-SHA256. MD5 is kept for legacy reasons, the remote HMAC adds a secret an attacker who steals the database won't have, scrypt slows brute-force guessing, and the final step shortens the output. — [David Wong, cryptologie.net](https://cryptologie.net/posts/how-facebook-hash-its-passwords/)
- **Critique (Oct 2025):** a paper on arXiv, "Hash chaining degrades security at Facebook," argues that because the chain starts with MD5, the final outputs effectively correspond to MD5 outputs, and it presents an exploit. — [arXiv 2510.12665](https://arxiv.org/abs/2510.12665)
- **Meta plaintext password fine:** on 21 Mar 2019, Meta told Ireland's Data Protection Commission (DPC) it had "inadvertently stored certain passwords of social media users in 'plaintext' on its internal systems." On 27 Sep 2024 the DPC fined Meta €91M: €75M under GDPR Art. 5(1)(f) and 32(1) for inadequate security, plus €8M each for failing to notify and document the breach. Meta said there was no evidence of abuse. — [Irish DPC press release](https://www.dataprotection.ie/en/news-media/press-releases/DPC-announces-91-million-fine-of-Meta); [TechCrunch](https://techcrunch.com/2024/09/27/meta-fined-101-5m-for-2019-breach-that-exposed-hundreds-of-millions-of-facebook-passwords)
- **OWASP Password Storage Cheat Sheet:**
  - **Argon2id (preferred):** at least m=19 MiB, t=2, p=1.
  - **scrypt:** N=2^17, r=8, p=1.
  - **bcrypt (legacy only):** work factor ≥10. bcrypt ignores input past 72 bytes, so enforce that limit.
  - **PBKDF2-HMAC-SHA256:** 600,000 iterations, for when FIPS compliance is required.
  - **Pepper:** an optional secret, kept out of the database (for example in a vault or HSM), as defense in depth.

  — [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- **NIST SP 800-63B-4 (final July/Aug 2025) password rules:**
  - Minimum length is 15 characters when the password is the only factor and 8 when it is part of MFA.
  - Allow at least 64 characters, plus spaces and Unicode.
  - No composition rules such as required symbols.
  - No periodic forced changes, but force a change when there is evidence of compromise.
  - Check new passwords against a blocklist of common, expected or compromised values.
  - Allow password managers and pasting.
  - No visible hints and no security questions.
  - Limit failed attempts.

  — [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html). The appendix adds that the blocklist "should include passwords from previous breach corpuses." — [NIST Appendix A](https://pages.nist.gov/800-63-4/sp800-63b/passwords)
- **Session management:** Meta's Security Checkup includes reviewing "where you're logged in." Discord guidance stresses auditing active sessions and authorized apps because a stolen token gets around MFA. — [Meta Help](https://www.meta.com/help/meta-account/553000504008092/?ref=gtm); [SecurityScientist](https://www.securityscientist.net/blog/12-questions-and-answers-about-discord-account-compromised-what-to-do/)

### Inferences
- The Meta fine shows that good hashing can be undone by logging. Request bodies containing passwords must be scrubbed from logs, analytics and crash reports.
- Most platforms do not publish their current hashing algorithms. Facebook's 2014–2015 description is the best-known public example and should be presented as historical.

### Gaps
- I found no public, current descriptions of password hashing at X, TikTok, Discord, Reddit, LinkedIn or Snapchat.
- I did not find primary sources describing breached-password checks at specific social platforms (for example, a check on login against leaked credentials). Google's Password Checkup and Chrome breach warnings exist but were not researched in this pass.
- Historical breaches, such as the 2012 LinkedIn leak of unsalted SHA-1 hashes, are relevant teaching examples, but I did not source them in this pass.

## 6. Concrete, simple lessons for a small website

### Takeaway
A small site can apply most of what the large platforms do using standard libraries:
- hash with Argon2id or bcrypt
- check passwords against breach lists
- rate-limit logins
- offer TOTP and passkeys (WebAuthn)
- send new-login alerts
- show a session list with "log out everywhere"
- make account recovery harder to abuse than the login

### Cited Findings (each lesson tied to a source)
1. **Hash passwords properly.** Use Argon2id (m≥19 MiB, t=2, p=1), or bcrypt with cost ≥10 and a 72-byte cap, using a library. Never store plaintext or a fast hash such as MD5/SHA. — [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
2. **Keep passwords out of logs.** Meta's €91M fine came from passwords stored in plaintext internally, not from a weak hash. — [Irish DPC](https://www.dataprotection.ie/en/news-media/press-releases/DPC-announces-91-million-fine-of-Meta)
3. **Use modern password rules.** Require at least 15 characters for password-only accounts (8 when combined with MFA) and allow 64 or more. Do not require symbols, do not force periodic changes, and do not use security questions. Allow pasting and password managers. — [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html)
4. **Block breached and common passwords** at sign-up and password change, using a list that includes breach corpuses. — [NIST Appendix A](https://pages.nist.gov/800-63-4/sp800-63b/passwords)
5. **Rate-limit and throttle logins.** NIST calls throttling "the primary defense against online attacks" and caps consecutive failures at 100. — [NIST](https://pages.nist.gov/800-63-4/sp800-63b.html)
6. **Offer MFA, preferring phishing-resistant options.** Offer TOTP at minimum, and add WebAuthn passkeys or security keys, which are domain-bound so phishing sites cannot use them. SMS is a "restricted" fallback. Even SMS blocked 96% of bulk phishing in Google's data, while security keys blocked 100%. — [Discord WebAuthn blog](https://discord.com/blog/how-discord-modernized-mfa-with-webauthn); [Google Security Blog 2019](https://security.googleblog.com/2019/05/new-research-how-effective-is-basic.html); [NIST](https://pages.nist.gov/800-63-4/sp800-63b.html)
7. **Prompt or default users into MFA and passkeys.** Opt-in alone reached only about 2.6% at Twitter, while Google's auto-enrollment of more than 150M users cut compromises by 50%. — [ITPro (Twitter)](https://www.itpro.com/marketing-comms/social-media/368696/twitter-reports-largest-ever-data-requests-new-transparency-report); [ITPro (Google)](https://www.itpro.com/security/two-factor-authentication-2fa/362200/google-claims-default-2fa-reduced-account-breaches-by)
8. **Send new-login alerts and provide a session list with "log out of all devices."** This follows Meta's Security Checkup and is needed because stolen session tokens bypass MFA. — [Meta Help](https://www.meta.com/help/meta-account/553000504008092/?ref=gtm); [SecurityScientist](https://www.securityscientist.net/blog/12-questions-and-answers-about-discord-token/)
9. **Make recovery harder to abuse than the login.** Give users one-time backup codes, notify the old email or phone when recovery details change, and never let support staff or chatbots change recovery details without strong verification. This responds to the attacks seen at Instagram. — [Bitdefender](https://www.bitdefender.com/en-au/blog/hotforsecurity/hackers-hack-instagram-ask-meta-ai); [Snapchat Help](https://help.snapchat.com/hc/en-us/articles/7012345351700-How-do-I-set-up-Two-Factor-Authentication-2FA-on-Snapchat-with-an-authentication-app)
10. **Plan for domain changes.** Passkeys and security keys are tied to your domain, as X's forced re-enrollment for twitter.com to x.com in 2025 showed. — [TechCrunch](https://techcrunch.com/2025/10/27/psa-re-register-your-hardware-2fa-key-for-x-before-nov-10-to-avoid-getting-locked-out)

### Inferences
- For a student or hobby site, the highest-impact steps are an Argon2id or bcrypt library, a login rate limiter, TOTP or passkeys through a maintained library, and scrubbing passwords from logs. None of these needs a large security team.
- A small site can avoid the hardest problem, recovery, by using an established identity provider (for example "Sign in with Google") or by designing recovery around backup codes from the start. This is a judgment, not a sourced recommendation.

### Gaps
- I did not fetch the OWASP Authentication Cheat Sheet (account lockout and error-message guidance) or the FIDO Alliance's adoption statistics in this pass.
- I did not research the Have I Been Pwned "Pwned Passwords" k-anonymity API, a common tool for breached-password checks, in this pass.
