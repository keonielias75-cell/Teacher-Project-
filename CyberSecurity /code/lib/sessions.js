/**
 * sessions.js: from research notes: account_protection.md, breaches_lessons.md
 *
 *  - A stolen session token "bypasses your multi-factor authentication entirely",
 *    so users need a session list and "log out everywhere" (Meta Security Checkup).
 *  - Tokens must be revocable: Facebook 2018 "View As" leaked ~30M tokens and had
 *    to log out ~90M accounts.
 *  - Send a new-login alert when a device has never been seen before.
 *  - Store only a HASH of each token, so a database leak doesn't leak live sessions.
 */
import crypto from 'node:crypto';

const hashToken = (t) => crypto.createHash('sha256').update(t).digest('hex');

export class SessionStore {
  /**
   * @param {{ ttlMs?: number, idleMs?: number, onNewDevice?: (info) => void }} opts
   */
  constructor({ ttlMs = 30 * 24 * 3600e3, idleMs = 7 * 24 * 3600e3, onNewDevice = () => {} } = {}) {
    this.sessions = new Map();     // tokenHash -> session
    this.knownDevices = new Map(); // userId -> Set(deviceKey)
    this.ttlMs = ttlMs;
    this.idleMs = idleMs;
    this.onNewDevice = onNewDevice;
  }

  /** Start a session. Returns the raw token: put it in a Secure HttpOnly cookie. */
  create(userId, { userAgent = 'unknown', ip = 'unknown', now = Date.now() } = {}) {
    const token = crypto.randomBytes(32).toString('base64url'); // 256 bits: unguessable
    const id = crypto.randomUUID();
    const device = `${userAgent}`.slice(0, 200);
    this.sessions.set(hashToken(token), { id, userId, device, ip, createdAt: now, lastSeen: now });

    const seen = this.knownDevices.get(userId) || new Set();
    if (!seen.has(device)) {
      if (seen.size > 0) this.onNewDevice({ userId, device, ip, at: new Date(now).toISOString() });
      seen.add(device);
      this.knownDevices.set(userId, seen);
    }
    return token;
  }

  /** Look up a session from its token. Expired or idle sessions are removed. */
  get(token, now = Date.now()) {
    if (typeof token !== 'string' || !token) return null;
    const key = hashToken(token);
    const s = this.sessions.get(key);
    if (!s) return null;
    if (now - s.createdAt > this.ttlMs || now - s.lastSeen > this.idleMs) {
      this.sessions.delete(key);
      return null;
    }
    s.lastSeen = now;
    return s;
  }

  /** Everything the user needs for a "where you're logged in" page (no tokens!). */
  list(userId) {
    return [...this.sessions.values()]
      .filter((s) => s.userId === userId)
      .map(({ id, device, ip, createdAt, lastSeen }) => ({ id, device, ip, createdAt, lastSeen }));
  }

  /** Log out one device by its public id (only if it belongs to this user). */
  revoke(userId, sessionId) {
    for (const [key, s] of this.sessions) {
      if (s.userId === userId && s.id === sessionId) { this.sessions.delete(key); return true; }
    }
    return false;
  }

  /** "Log out everywhere": also used after a password change or a breach. */
  revokeAll(userId, { exceptToken } = {}) {
    const keep = exceptToken ? hashToken(exceptToken) : null;
    let n = 0;
    for (const [key, s] of this.sessions) {
      if (s.userId === userId && key !== keep) { this.sessions.delete(key); n++; }
    }
    return n;
  }

  /** Incident response: log out every user at once (Facebook did this for ~90M in 2018). */
  revokeEveryone() {
    const n = this.sessions.size;
    this.sessions.clear();
    return n;
  }
}
