/**
 * rateLimiter.js: from research notes: bug_bounty_abuse_defense.md, breaches_lessons.md
 *
 *  - Snapchat 2014: "Find Friends" had no rate limit → 4.6M phone numbers leaked.
 *  - Facebook 2018–19: contact importer abused → 533M users, €265M fine.
 *  - NIST calls login throttling "the primary defense against online attacks"
 *    and caps consecutive failures at 100.
 *  - OWASP Automated Threats: credential stuffing (OAT-008), brute force (OAT-007),
 *    scraping (OAT-011). Answer with HTTP 429 + Retry-After.
 *  - "Use cheap checks first" (Meta Sigma): this in-memory check runs before any
 *    database query or CAPTCHA call.
 */

/** Sliding-window limiter: at most `limit` hits per `windowMs` for each key. */
export class RateLimiter {
  constructor({ limit, windowMs }) {
    this.limit = limit;
    this.windowMs = windowMs;
    this.hits = new Map(); // key -> array of timestamps
  }

  /** @returns {{ allowed: boolean, remaining: number, retryAfterSec: number }} */
  hit(key, now = Date.now()) {
    const since = now - this.windowMs;
    const list = (this.hits.get(key) || []).filter((t) => t > since);
    if (list.length >= this.limit) {
      this.hits.set(key, list);
      return { allowed: false, remaining: 0, retryAfterSec: Math.ceil((list[0] + this.windowMs - now) / 1000) };
    }
    list.push(now);
    this.hits.set(key, list);
    if (this.hits.size > 50_000) this.#sweep(now); // keep memory bounded
    return { allowed: true, remaining: this.limit - list.length, retryAfterSec: 0 };
  }

  reset(key) { this.hits.delete(key); }

  #sweep(now) {
    for (const [k, list] of this.hits) if (!list.length || list[list.length - 1] <= now - this.windowMs) this.hits.delete(k);
  }
}

/**
 * Login throttle: limits per IP AND per account (attackers rotate IPs, or spray one
 * password across many accounts). Failures add a growing delay; after 100
 * consecutive failures the account is locked until reset (NIST's cap).
 */
export class LoginThrottle {
  constructor({
    perIp = new RateLimiter({ limit: 20, windowMs: 15 * 60e3 }),
    perAccount = new RateLimiter({ limit: 10, windowMs: 15 * 60e3 }),
    maxConsecutiveFailures = 100,
  } = {}) {
    this.perIp = perIp;
    this.perAccount = perAccount;
    this.maxFailures = maxConsecutiveFailures;
    this.failures = new Map(); // account -> consecutive failures
  }

  /** Call BEFORE checking the password. */
  check(ip, account, now = Date.now()) {
    const acct = normalize(account);
    if ((this.failures.get(acct) || 0) >= this.maxFailures) {
      return { allowed: false, reason: 'locked', retryAfterSec: 0 };
    }
    const a = this.perIp.hit(`ip:${ip}`, now);
    if (!a.allowed) return { allowed: false, reason: 'ip', retryAfterSec: a.retryAfterSec };
    const b = this.perAccount.hit(`acct:${acct}`, now);
    if (!b.allowed) return { allowed: false, reason: 'account', retryAfterSec: b.retryAfterSec };
    return { allowed: true, delayMs: this.delayFor(acct) };
  }

  /** Extra wait before answering: 0, 0, 0, 250ms, 500ms, 1s, 2s … capped at 5s. */
  delayFor(account) {
    const f = this.failures.get(normalize(account)) || 0;
    return f < 3 ? 0 : Math.min(5000, 250 * 2 ** (f - 3));
  }

  recordFailure(account) {
    const acct = normalize(account);
    this.failures.set(acct, (this.failures.get(acct) || 0) + 1);
  }

  recordSuccess(account) {
    const acct = normalize(account);
    this.failures.delete(acct);
    this.perAccount.reset(`acct:${acct}`);
  }

  unlock(account) { this.failures.delete(normalize(account)); }
}

/**
 * Spike detector for alerting (OWASP A09: Security Logging & Alerting Failures).
 * Fires `onSpike` when events in the last `windowMs` exceed `threshold`.
 */
export class SpikeMonitor {
  constructor({ threshold = 50, windowMs = 60e3, onSpike = () => {} } = {}) {
    this.limiter = new RateLimiter({ limit: threshold, windowMs });
    this.onSpike = onSpike;
    this.alerting = false;
  }

  record(event = 'event', now = Date.now()) {
    const r = this.limiter.hit(event, now);
    if (!r.allowed && !this.alerting) {
      this.alerting = true;
      this.onSpike({ event, at: new Date(now).toISOString(), threshold: this.limiter.limit, windowMs: this.limiter.windowMs });
    } else if (r.allowed) {
      this.alerting = false;
    }
  }
}

const normalize = (s) => String(s || '').trim().toLowerCase();
