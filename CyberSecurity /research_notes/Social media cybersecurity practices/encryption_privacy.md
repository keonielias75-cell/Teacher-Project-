# Encryption and Privacy Engineering at Social Media Platforms (as of December 2026)

Research notes compiled 2026-12-08. Student audience. Every claim carries an inline source. Items marked "[not re-verified]" come from well-known primary pages I did not fetch in this session. The report writer should treat them as lower confidence.

## 1. End-to-end encryption (E2EE) status per platform, and key transparency

### Takeaway
By late 2026, E2EE is on by default for WhatsApp (since 2016), Messenger personal chats (rollout began Dec 2023), Discord voice and video (fully enforced March 2026), and cross-platform RCS between iPhone and Android (beta since May 2026). Instagram has **removed** its opt-in DM encryption (8 May 2026). TikTok has publicly refused to add E2EE to DMs (March 2026). X's "Chat/XChat" claims E2EE, but researchers consider its design weak. Snapchat encrypts Snaps (photos and videos) end to end but not text chats. The 2026 picture is mixed: encryption advanced on some platforms and went backwards on others, and that split is itself a teaching point.

### Cited Findings

**WhatsApp (Meta)**
- WhatsApp completed its rollout of the Signal Protocol for all messages in April 2016 [not re-verified] — [Signal blog: "WhatsApp's Signal Protocol integration is now complete"](https://signal.org/blog/whatsapp-complete/)
- Meta still points users to WhatsApp as the place where E2EE stays the default for messages and calls, which it said while removing encryption from Instagram DMs (2026) — [Euronews, 8 May 2026](https://www.euronews.com/next/2026/05/08/instagram-is-dropping-end-to-end-encrypted-chats-this-is-what-is-changing); [MacRumors, 8 May 2026](https://macrumors.com/2026/05/08/instagram-end-to-end-encryption/)
- **Key transparency (April 2023):** WhatsApp announced key transparency. Its key directory is hardened against tampering and outside parties can audit every change. Meta open-sourced the underlying **Auditable Key Directory (AKD)** library so that anyone can check audit proofs — [Meta Engineering, 13 Apr 2023](https://engineering.fb.com/2023/04/13/security/whatsapp-key-transparency/); [WhatsApp Key Transparency Whitepaper](https://www.whatsapp.com/security/WhatsApp-Key-Transparency-Whitepaper.pdf); [AKD on GitHub](https://github.com/facebook/akd)
- NCC Group audited the AKD library in August 2023, sponsored by Meta for its WhatsApp deployment — [akd crate README](https://docs.rs/crate/akd/0.12.0/source/README.md)
- Cloudflare runs an independent public auditor that verifies WhatsApp's key-transparency log, so the checking does not rely on Meta alone — [Cloudflare blog: key transparency](https://blog.cloudflare.com/key-transparency)
- Academic paper on the underlying design ("Parakeet") — [IACR ePrint 2023/081](https://eprint.iacr.org/2023/081.pdf)

**Facebook Messenger (Meta)**
- On 6 Dec 2023 Meta announced default E2EE for personal Messenger chats and calls. Opt-in E2EE had existed since 2016. Meta said the global rollout would take "a number of months" — [Meta Newsroom, Dec 2023](https://about.fb.com/news/2023/12/default-end-to-end-encryption-on-messenger/); [Meta Engineering, 6 Dec 2023](https://engineering.fb.com/2023/12/06/security/building-end-to-end-security-for-messenger/); [EFF](https://www.eff.org/deeplinks/2023/12/meta-announces-end-end-encryption-default-messenger)
- IEEE Spectrum reported that all users would get default E2EE over the course of 2024 — [IEEE Spectrum](https://spectrum.ieee.org/end-to-end-encryption-messenger)
- **Labyrinth** is Meta's protocol for keeping E2EE message history on Meta's servers in encrypted form, which lets it support multiple devices and new phones without Meta being able to read the content — [Labyrinth whitepaper, 6 Dec 2023 (PDF)](https://engineering.fb.com/wp-content/uploads/2023/12/theLabyrintHencryptedMessagestorageProtocol_12-6-2023.pdf)
- Labyrinth 1.1 (May 2026) added a sub-protocol to make encrypted backups survive lost or switched devices and long gaps between logins — [Meta Engineering, 11 May 2026](https://engineering.fb.com/2026/05/11/security/labyrinth-1-1-end-to-end-encrypted-e2ee-backups-more-reliable/)
- Key transparency came to Messenger in November 2025, using the same AKD library as WhatsApp — [Meta Engineering, 20 Nov 2025](https://engineering.fb.com/2025/11/20/security/key-transparency-comes-to-messenger/)
- Status caveat: in 2026, Messenger's support page reportedly still says Meta "is in the process of securing personal messages with end-to-end encryption by default". This is secondhand, because I did not open the Meta page — [Euronews, 8 May 2026](https://www.euronews.com/next/2026/05/08/instagram-is-dropping-end-to-end-encrypted-chats-this-is-what-is-changing)

**Instagram DMs (Meta)**
- Instagram DM E2EE was **opt-in, never default**. Meta's support page said the feature would "no longer be supported after May 8, 2026" — [Engadget](https://engadget.com/social-media/meta-is-killing-end-to-end-encryption-in-instagram-dms-195207421.html); [9to5Google, 13 Mar 2026](https://9to5google.com/2026/03/13/meta-is-killing-end-to-end-encryption-for-instagram-dms-soon/); [MacRumors, 8 May 2026](https://macrumors.com/2026/05/08/instagram-end-to-end-encryption/)
- The reported reason is low uptake. Previously encrypted chats were reportedly moved to storage that Meta can access — [ghacks, 9 May 2026](https://www.ghacks.net/2026/05/09/instagram-removes-end-to-end-encryption-from-direct-messages-giving-meta-access-to-chat-content/); [Bitdefender](https://www.bitdefender.com/en-us/blog/hotforsecurity/instagram-drops-encrypted-dms)
- 9to5Mac argued that most users' Instagram DMs "were likely never encrypted to begin with", because the feature was opt-in — [9to5Mac, 17 Mar 2026](https://9to5mac.com/2026/03/17/security-bite-your-instagram-dms-were-likely-never-encrypted-to-begin-with/)
- Conflict note: a March 2026 TechCrunch/BBC-sourced list still named Instagram among the apps using E2EE. That list predates the May 2026 removal — [TechCrunch, 4 Mar 2026](https://techcrunch.com/2026/03/04/tiktok-wont-add-end-to-end-encryption-to-direct-messages-report-says/)

**X / Twitter ("Chat" / "XChat")**
- X began rolling out its encrypted "Chat"/"XChat" feature more broadly in September 2025 — [TechCrunch, 4 Sep 2025](https://techcrunch.com/2025/09/04/xs-encrypted-dm-feature-xchat-is-rolling-out-more-broadly); [TechCrunch, 5 Sep 2025](https://techcrunch.com/2025/09/05/x-is-now-offering-me-end-to-end-encrypted-chat-you-probably-shouldnt-trust-it-yet/)
- Each user's private key is encrypted with a **4-digit PIN** and stored on X's servers (the Juicebox protocol, with HSMs). X itself admits that "a malicious insider or X itself" could compromise encrypted conversations — [TechCrunch, 5 Sep 2025](https://techcrunch.com/2025/09/05/x-is-now-offering-me-end-to-end-encrypted-chat-you-probably-shouldnt-trust-it-yet/)
- X's help center says the implementation is **not forward secure**: a compromised key exposes past messages. Metadata such as recipient and timestamps is not encrypted — [X Help: About Chat](https://help.x.com/en/using-x/about-chat); [X Help: encrypted DMs](https://help.x.com/en/using-x/encrypted-direct-messages)
- Researcher Matthew Garrett said he would not trust it more than unencrypted DMs without a full audit. Others called the E2EE "critically weak" — [TechCrunch](https://techcrunch.com/2025/09/05/x-is-now-offering-me-end-to-end-encrypted-chat-you-probably-shouldnt-trust-it-yet/); [CyberInsider](https://cyberinsider.com/xchats-end-to-end-encryption-critically-weak-warns-researcher/); [The Register, 3 Jun 2025](https://www.theregister.com/2025/06/03/xs_new_encrypted_xchat_feature/); [Kaspersky](https://www.kaspersky.com/blog/xchat-privacy-security-risks/55930/)
- A standalone XChat app launched on iOS/iPadOS in 2026. Heise reports that keys are still stored on X's servers and that there is still no forward secrecy — [heise](https://heise.de/-11276720); [Express Tribune, Apr 2026](https://tribune.com.pk/story/2577100/x-chat-encryption-protocols-fail-basic-security-tests)
- X publishes a developer "cryptography primer" describing a conversation-key model, in which the server stores only ciphertext and wrapped keys — [docs.x.com XChat cryptography primer](https://docs.x.com/xchat/cryptography-primer)

**Discord (DAVE)**
- Discord introduced **DAVE** in September 2024. It is an open, audited protocol (Trail of Bits) for E2EE audio and video. It uses **MLS** (Messaging Layer Security) for group key exchange and encrypts each media frame with a per-sender key through WebRTC encoded transforms — [Discord blog: Meet DAVE](https://discord.com/blog/meet-dave-e2ee-for-audio-video); [The Hacker News, Sep 2024](https://thehackernews.com/2024/09/discord-introduces-dave-protocol-for.html)
- Discord says it finished migrating all platforms at the beginning of March 2026. Every voice and video call (DMs, group DMs, voice channels, Go Live) is now E2EE by default. **Stage channels are excluded**, and older clients that cannot run DAVE were cut off — [Discord blog: every call E2EE](https://discord.com/blog/every-voice-and-video-call-on-discord-is-now-end-to-end-encrypted); [Discord: bringing DAVE to all platforms](https://discord.com/blog/bringing-dave-to-all-discord-platforms); [MacRumors, 20 May 2026](https://www.macrumors.com/2026/05/20/discord-voice-video-calls-e2ee-default/); [TheNextWeb, 19 May 2026](https://thenextweb.com/news/discord-end-to-end-encrypted-voice-video-all-users)
- **Text messages are NOT E2EE.** Discord keeps text readable for content moderation, and EFF criticized that choice — [EFF, Sep 2024](https://www.eff.org/deeplinks/2024/09/discords-end-end-encryption-voice-and-video-step-forward-privacy-all); [TechRepublic](https://www.techrepublic.com/de/article/news-discord-dave-end-to-end-encryption/)

**Snapchat**
- Snapchat said in 2019 that it had E2EE for Snaps (photos and videos) but not for text chats or group chats — [NZ Herald, Jan 2019](https://nzherald.co.nz/business/snapchat-beefs-up-security-for-messages/6N5ZSYGDOLGXA532R6OWHEH7RE); [Comparitech](https://comparitech.com/blog/vpn-privacy/is-snapchat-encrypted)
- Proton notes that Snapchat's current privacy policy does not mention E2EE, so the current scope is unclear — [Proton](https://proton.me/blog/is-snapchat-safe)

**TikTok**
- In March 2026, TikTok told the BBC that it **will not** add E2EE to DMs because encryption would stop police and safety teams from reading messages when needed. It framed the decision as protecting younger users. DMs use "standard encryption" (in transit and at rest), and authorized employees can access them — [TechCrunch, 4 Mar 2026](https://techcrunch.com/2026/03/04/tiktok-wont-add-end-to-end-encryption-to-direct-messages-report-says/); [Engadget](https://www.engadget.com/apps/tiktok-wont-add-end-to-end-encryption-to-dms-123431502.html); [9to5Mac](https://9to5mac.com/2026/03/04/tiktok-says-it-wont-introduce-end-to-end-encryption-for-dms/)
- The Internet Watch Foundation (a child-safety charity) praised the decision. Privacy experts criticized it — [IWF](https://www.iwf.org.uk/news-media/blogs/tik-tok-s-bold-step-puts-children-s-safety-before-the-rush-for-extreme-privacy-more-should-follow-their-example/); [Cybernews](https://cybernews.com/security/tiktok-end-to-end-encryption-privacy/)

**Google Messages / RCS**
- Android-to-Android RCS chats in Google Messages were already E2EE using the Signal Protocol, but chats with iPhones were not — [EFF, May 2026](https://www.eff.org/deeplinks/2026/05/victory-end-end-encrypted-rcs-comes-apple-and-android-chats)
- On 11 May 2026, Apple and Google began rolling out **cross-platform E2EE RCS** in beta (iOS 26.5 with supported carriers, plus the latest Google Messages). It is based on GSMA RCS Universal Profile 3.0, which uses IETF **MLS**, and is on by default where supported — [Google blog](https://blog.google/products-and-platforms/platforms/android/android-ios-end-to-end-encrypted-rcs-messaging); [Apple Newsroom, May 2026](https://www.apple.com/newsroom/2026/05/end-to-end-encrypted-rcs-messaging-begins-rolling-out-today-in-beta/)
- Caveat: EFF warns that iCloud backups may not be E2EE unless Advanced Data Protection is turned on — [EFF](https://www.eff.org/deeplinks/2026/05/victory-end-end-encrypted-rcs-comes-apple-and-android-chats)

**Reddit, LinkedIn, YouTube**
- I found no source showing that Reddit chat, LinkedIn messages or YouTube offer E2EE. See Gaps.

### Inferences
- Two technical standards keep coming up. The **Signal Protocol** (WhatsApp, Messenger, Google Messages 1:1) handles pairwise messaging, and **MLS** (Discord DAVE, cross-platform RCS) handles large groups efficiently. MLS appears to be becoming the interoperable standard.
- "Encrypted" claims need checking for three things: where the keys live, whether there is forward secrecy, and whether the keys can be audited (key transparency). X's Chat is a useful case study of "E2EE in name" with weak key custody.
- Platforms that keep content readable (TikTok DMs, Discord text, Snapchat chats, Instagram after May 2026) all cite **content moderation and child safety**. That tension between privacy and safety is the central policy debate.
- Key transparency (WhatsApp in 2023, Messenger in 2025) addresses the remaining weak point of E2EE: a server quietly swapping in a fake public key.

### Gaps
- Exact completion date of Messenger's default-E2EE rollout, and whether group chats are fully covered as of Dec 2026. Meta's support language is ambiguous.
- Current official Snapchat E2EE scope: I found no 2025–2026 primary statement.
- Reddit chat, LinkedIn messaging and YouTube: I found no evidence of E2EE, though I did not search specifically for a negative confirmation from each company.
- Whether X has published its promised whitepaper or open-sourced the code: I found no confirmation.
- Whether TikTok's US joint venture follows the same no-E2EE policy is unclear (Engadget raised the question).

## 2. Encryption in transit and at rest; key management

### Takeaway
All major platforms serve traffic over HTTPS/TLS. For server-side data that is not E2EE (most posts, profiles, DMs on TikTok, Discord text and Instagram), the protection is encryption at rest plus access controls, which means the company holds the keys. Hardware security modules (HSMs) and server-side key-backup schemes are the main key-management tools that showed up in this research.

### Cited Findings
- TikTok describes its non-E2EE DMs as using "standard encryption", meaning encrypted in transit and at rest but readable by authorized staff — [TechCrunch, Mar 2026](https://techcrunch.com/2026/03/04/tiktok-wont-add-end-to-end-encryption-to-direct-messages-report-says/)
- X stores users' E2EE private keys on its servers inside HSMs, protected by a user PIN via the Juicebox protocol. This shows how key backup can become the weakest link — [TechCrunch, Sep 2025](https://techcrunch.com/2025/09/05/x-is-now-offering-me-end-to-end-encrypted-chat-you-probably-shouldnt-trust-it-yet/)
- Meta's Labyrinth stores E2EE message history server-side but encrypted under keys that Meta does not hold, and rotates keys when a device is removed — [Labyrinth whitepaper](https://engineering.fb.com/wp-content/uploads/2023/12/theLabyrintHencryptedMessagestorageProtocol_12-6-2023.pdf)
- Under TikTok's US joint venture (Jan 2026), US user data is hosted on Oracle cloud infrastructure, and Oracle acts as "trusted security partner", auditing compliance and reviewing source code — [Malwarebytes, Jan 2026](https://www.malwarebytes.com/blog/news/2026/01/tiktok-narrowly-avoids-a-us-ban-by-spinning-up-a-new-american-joint-venture); [Hypebeast](https://hypebeast.com/2026/1/tiktok-usds-joint-venture-puts-u-s-user-data-in-oracle-cloud)
- [not re-verified] Google documents default encryption in transit (TLS for external traffic; its ALTS protocol internally) and default encryption at rest (AES-256) across its services — [Google Cloud: Encryption in transit](https://cloud.google.com/docs/security/encryption-in-transit); [Google Cloud: Default encryption at rest](https://cloud.google.com/docs/security/encryption/default-encryption)

### Inferences
- In-transit and at-rest encryption protect against outside attackers and stolen disks. They do **not** stop the company, a rogue insider or a legal demand. That gap is exactly what E2EE closes.
- Where keys are stored (on the device, in a PIN-protected HSM, or in a cloud provider's KMS) matters more than which cipher is used.

### Gaps
- I did not fetch primary sources on platform-wide TLS 1.3 / QUIC adoption (e.g., Meta's mvfst/QUIC, Google QUIC/HTTP3) or on per-platform at-rest key management (Meta, Reddit, LinkedIn, Snap). Suggested follow-ups: engineering.fb.com posts on QUIC, Cloudflare Radar statistics on TLS 1.3/HTTP3 share, and the Google pages listed above.

## 3. Privacy engineering and regulatory drivers

### Takeaway
Large fines and consent orders, mostly from the Irish DPC (lead EU regulator for most platforms) and the US FTC, have forced structural privacy programs: independent privacy committees, outside assessors, data localization (TikTok Project Texas, then the 2026 US joint venture) and limits on international transfers. Unlawful cross-border transfers and unlawful legal bases for ad targeting are the most heavily fined issues.

### Cited Findings
**Major enforcement actions (chronological)**
- **FTC v. Facebook, July 2019: $5 billion** civil penalty for violating a 2012 order, which the FTC called the largest privacy penalty ever. The order created an **independent board-level privacy committee**, an **independent third-party assessor** (removable only by that committee and the FTC) that does its own sampling and testing, and **quarterly privacy review reports** to the CEO and assessor — [FTC press release](https://ftc.gov/news-events/press-releases/2019/07/ftc-imposes-5-billion-penalty-sweeping-new-privacy-restrictions); [FTC order fact sheet](https://www.ftc.gov/system/files/attachments/press-releases/ftc-imposes-5-billion-penalty-sweeping-new-privacy-restrictions-facebook/2019_order_fact_sheet_facebook.pdf); [DOJ](https://www.justice.gov/opa/pr/facebook-agrees-pay-5-billion-and-implement-robust-new-protections-user-information)
- Critics argued the settlement was too lenient — [TechCrunch, Jul 2019](https://techcrunch.com/2019/07/24/9-reasons-the-facebook-ftc-settlement-is-a-joke)
- **Meta, May 2023: €1.2 billion** (largest GDPR fine to date) for transferring EU Facebook users' data to the US under standard contractual clauses. The EDPB binding decision of 13 April 2023 required the fine after the Irish DPC had initially not proposed one. Meta was ordered to suspend the transfers within 5 months — [EDPB](https://www.edpb.europa.eu/node/6052_en); [Irish DPC decision](https://dataprotection.ie/en/dpc-guidance/decisions/inquiry-concerning-data-transfers-eueea-us-meta-platforms-ireland-limited-its-facebook-service); [noyb](https://noyb.eu/node/431)
  - Euronews refers to a "€1.55 billion" Meta penalty in 2023, which conflicts with the official €1.2B figure. Use €1.2B, the EDPB/DPC figure — [Euronews](https://www.euronews.com/2024/10/24/irish-watchdog-slaps-linkedin-with-310m-fine-for-gdpr-violations)
- **TikTok, Sept 2023: €345 million** for children's privacy failures — [TechRadar summary](https://www.techradar.com/computing/cyber-security/tiktok-hit-by-a-eur530-million-fine-in-the-eu-for-illegally-sending-europeans-data-to-china)
- **LinkedIn, 24 Oct 2024: €310 million** (three fines: €105M + €110M + €95M) for unlawful processing for behavioural analysis and targeted advertising. LinkedIn had no valid legal basis under consent, legitimate interests or contract, and also failed on transparency. It received a reprimand and was ordered to comply within 3 months — [Irish DPC press release](https://www.dataprotection.ie/en/news-media/press-releases/irish-data-protection-commission-fines-linkedin-ireland-eu310-million); [DPC decision](https://dataprotection.ie/en/dpc-guidance/decisions/inquiry-linkedin-ireland-unlimited-company-october-2024)
- **TikTok, 2 May 2025: €530 million** (€485M for Art. 46(1) unlawful transfers to China, plus €45M for Art. 13(1)(f) transparency). TikTok could not show that EEA data accessed remotely by staff in China had protection "essentially equivalent" to EU law. In April 2025 TikTok admitted that some EEA data had been stored on Chinese servers despite earlier denials. It was ordered to suspend China transfers if not compliant within 6 months, and it is appealing — [Irish DPC](https://www.dataprotection.ie/news-media/latest-news/irish-data-protection-commission-fines-tiktok-eu530-million-and-orders-corrective-measures-following); [EDPB](https://www.edpb.europa.eu/news/irish-supervisory-authority-fines-tiktok-eu530-million-and-orders-corrective-measures_en)

**TikTok data localization: Project Texas, then the US joint venture**
- Project Texas (2023 proposal) offered US data storage on Oracle, an independent board and government code review — [Malwarebytes, Jan 2026](https://www.malwarebytes.com/blog/news/2026/01/tiktok-narrowly-avoids-a-us-ban-by-spinning-up-a-new-american-joint-venture)
- In January 2026 TikTok USDS Joint Venture LLC was formed. ByteDance holds just under 20%; Oracle, Silver Lake and MGX hold about 15% each; the board has seven members with an American majority. Oracle hosts the data, audits it and reviews source code, and the algorithm is reportedly retrained on US data under Oracle's oversight — [Fortune, 27 Jan 2026](https://fortune.com/2026/01/27/tiktok-deal-china-us-bytedance-winner-trump/); [Fortune, 19 Dec 2025](https://fortune.com/2025/12/19/tiktok-agrees-u-s-joint-venture-deal-with-oracle-silver-lake-and-mgx/); [Malwarebytes](https://www.malwarebytes.com/blog/news/2026/01/tiktok-narrowly-avoids-a-us-ban-by-spinning-up-a-new-american-joint-venture)
- Skepticism: in a July 2024 court filing, the DOJ said that ensuring compliance "would require resources far beyond what the U.S. government and Oracle possess" — [Malwarebytes](https://www.malwarebytes.com/blog/news/2026/01/tiktok-narrowly-avoids-a-us-ban-by-spinning-up-a-new-american-joint-venture)
- Sources differ on exact ownership percentages — [Malwarebytes](https://www.malwarebytes.com/blog/news/2026/01/tiktok-narrowly-avoids-a-us-ban-by-spinning-up-a-new-american-joint-venture)

**Employee access controls and insider risk**
- The TikTok €530M case turned on **remote employee access** from China, not only on where servers sit. This shows that access control is a data-protection issue in its own right — [Irish DPC](https://www.dataprotection.ie/news-media/latest-news/irish-data-protection-commission-fines-tiktok-eu530-million-and-orders-corrective-measures-following)
- TikTok confirms that "authorized employees" can access DMs, for example for law-enforcement requests — [TechCrunch, Mar 2026](https://techcrunch.com/2026/03/04/tiktok-wont-add-end-to-end-encryption-to-direct-messages-report-says/)
- X's own threat model names "a malicious insider or X itself" as a risk to its encrypted chats — [TechCrunch, Sep 2025](https://techcrunch.com/2025/09/05/x-is-now-offering-me-end-to-end-encrypted-chat-you-probably-shouldnt-trust-it-yet/)

### Inferences
- The biggest GDPR fines are about **where data goes and on what legal basis**, not about breaches by hackers. Privacy engineering covers lawful purpose, transparency and data flows, not only encryption.
- The FTC 2019 order is a template for "privacy governance": independent oversight, outside assessors and documented privacy reviews of new products.
- Data localization (Project Texas, then the joint venture) is a political and legal fix, and regulators doubt whether it can be verified technically.

### Gaps
- Details of internal privacy-review processes (e.g., Meta's privacy review program after 2019, Google's privacy design reviews) were not researched. Meta's annual "Privacy Progress" updates would be a good primary source.
- Outcomes of the TikTok €530M and LinkedIn €310M appeals as of Dec 2026 were not checked.
- Data-minimization practices at specific platforms (retention limits, deletion timelines) were not researched.

## 4. Practical lessons for a small website

### Takeaway
A small site can apply the same principles at small scale: HTTPS everywhere, collect less data, hash passwords with a slow algorithm (Argon2id preferred), encrypt the few sensitive fields you must keep, keep secrets out of code, and limit who can access production data. The platform fines above show that "don't collect it" is the cheapest protection.

### Cited Findings
- **Password storage:** OWASP recommends **Argon2id** for new systems, with scrypt when Argon2id is unavailable, PBKDF2 when FIPS-140 compliance is required, and bcrypt only for legacy systems. Never store plaintext passwords, and never use fast hashes like plain SHA-256 — [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
  - Suggested Argon2id minimum: 19 MiB memory, 2 iterations, parallelism 1. A secondary source gave 15 MiB, so the report writer should check the OWASP page — [OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- **Data minimization:** the LinkedIn €310M fine came from processing personal data without a valid legal basis, which is a warning against collecting or profiling "just in case" — [Irish DPC](https://www.dataprotection.ie/en/news-media/press-releases/irish-data-protection-commission-fines-linkedin-ireland-eu310-million)
- **Transparency:** both the TikTok €530M and LinkedIn €310M decisions included separate fines for failing to tell users clearly what happens to their data. A clear privacy notice is a low-cost requirement — [Irish DPC on TikTok](https://www.dataprotection.ie/news-media/latest-news/irish-data-protection-commission-fines-tiktok-eu530-million-and-orders-corrective-measures-following); [Irish DPC on LinkedIn](https://www.dataprotection.ie/en/news-media/press-releases/irish-data-protection-commission-fines-linkedin-ireland-eu310-million)
- **Key custody:** the X Chat example shows that encryption is only as strong as where its keys are stored (a 4-digit PIN protecting server-stored keys) — [TechCrunch](https://techcrunch.com/2025/09/05/x-is-now-offering-me-end-to-end-encrypted-chat-you-probably-shouldnt-trust-it-yet/)
- [not re-verified] HTTPS/TLS configuration, secrets management and field-level encryption guidance — [OWASP Transport Layer Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html); [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html); [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html); [Let's Encrypt (free TLS certificates)](https://letsencrypt.org/)

### Inferences
- A student checklist could be:
  1. HTTPS with a free certificate, redirecting HTTP to HTTPS.
  2. Collect only the fields you need and set deletion periods.
  3. Hash passwords with Argon2id, or use a reputable auth provider.
  4. Encrypt sensitive fields with a key stored outside the database.
  5. Keep secrets in environment variables or a secrets manager, never in Git (add `.env` to `.gitignore`).
  6. Use least-privilege database accounts and limit staff access.
  7. Publish a plain-language privacy notice.
- The small-site version of "key transparency" or E2EE is usually unnecessary. The main risks are leaked credentials, plaintext passwords and over-collection.

### Gaps
- I did not fetch the OWASP TLS, Secrets Management or Cryptographic Storage cheat sheets in this session, so their specific recommendations should be verified before quoting.
- I found no authoritative statistic on how many small-site breaches involve plaintext passwords or secrets committed to Git. Possible sources are GitGuardian's annual "State of Secrets Sprawl" report and the Verizon DBIR.
