/**
 * adminAccess.js: from research note: breaches_lessons.md
 *
 *  - Twitter 2020: phone scammers tricked 4 employees, then used internal admin
 *    tools to hijack celebrity accounts. NYDFS cited weak access controls and
 *    monitoring, and "no malware, no exploits, and no backdoors".
 *  - Discord 2023/2025: outsourced support saw too much (incl. ~70,000 ID photos).
 *  Lessons: least-privilege roles, an audit log of every admin action, require
 *  strong MFA for admins, and an incident plan.
 *  (OWASP Top 10:2025 #1 is Broken Access Control.)
 */
import crypto from 'node:crypto';

/** Each role gets only what it needs. Support can't change emails; nobody reads passwords. */
export const ROLES = {
  user:    [],
  support: ['user:view_basic', 'ticket:reply'],
  moderator: ['user:view_basic', 'content:remove', 'user:suspend'],
  admin:   ['user:view_basic', 'user:view_private', 'user:suspend', 'content:remove',
            'account:change_email', 'account:reset_mfa', 'sessions:revoke_all'],
};

/** Actions risky enough to need a fresh MFA check AND a written reason. */
export const SENSITIVE = new Set(['account:change_email', 'account:reset_mfa', 'user:view_private']);

export class AccessControl {
  constructor({ roles = ROLES, onAlert = () => {} } = {}) {
    this.roles = roles;
    this.log = [];        // append-only audit log
    this.onAlert = onAlert;
  }

  /**
   * Check and record an admin action.
   * @param {{ id: string, role: string, mfaVerifiedAt?: number, phishingResistantMfa?: boolean }} actor
   * @param {string} permission
   * @param {{ target?: string, reason?: string, now?: number }} ctx
   * @returns {{ allowed: boolean, why?: string }}
   */
  authorize(actor, permission, { target, reason, now = Date.now() } = {}) {
    let result = { allowed: true };
    const perms = this.roles[actor?.role] || [];
    if (!perms.includes(permission)) {
      result = { allowed: false, why: `role "${actor?.role}" lacks "${permission}"` };
    } else if (SENSITIVE.has(permission)) {
      if (!actor.phishingResistantMfa) result = { allowed: false, why: 'sensitive actions need a passkey / security key login' };
      else if (!actor.mfaVerifiedAt || now - actor.mfaVerifiedAt > 10 * 60e3) result = { allowed: false, why: 're-verify MFA (older than 10 minutes)' };
      else if (!reason || reason.trim().length < 10) result = { allowed: false, why: 'a written reason is required' };
    }
    this.#record({ at: new Date(now).toISOString(), actor: actor?.id, role: actor?.role, permission, target, reason, ...result });
    if (!result.allowed && SENSITIVE.has(permission)) this.onAlert({ actor: actor?.id, permission, target, why: result.why });
    return result;
  }

  #record(entry) {
    // Each entry includes the hash of the previous one, so edits to old entries are detectable.
    const prev = this.log.length ? this.log[this.log.length - 1].hash : 'genesis';
    const hash = crypto.createHash('sha256').update(prev + JSON.stringify(entry)).digest('hex');
    this.log.push(Object.freeze({ ...entry, prev, hash }));
  }

  /** True if nobody has tampered with the audit log. */
  verifyLog() {
    let prev = 'genesis';
    for (const e of this.log) {
      const { prev: p, hash, ...entry } = e;
      if (p !== prev) return false;
      if (crypto.createHash('sha256').update(prev + JSON.stringify(entry)).digest('hex') !== hash) return false;
      prev = hash;
    }
    return true;
  }
}

/**
 * Incident response, written down BEFORE you need it.
 * €16M of Meta's €91M fine was for failing to notify and document a breach.
 * (GDPR Art. 33: notify the regulator within 72 hours where it applies.)
 */
export function incidentPlan({ detectedAt = new Date(), contact = 'security@your-site.example' } = {}) {
  const deadline = new Date(detectedAt.getTime() + 72 * 3600e3);
  return [
    { step: 1, do: 'Contain: revoke all sessions, rotate leaked keys/passwords, disable the broken feature.' },
    { step: 2, do: 'Preserve logs (don\'t delete evidence). Write down what happened and when.' },
    { step: 3, do: `Notify the regulator if personal data was exposed. Deadline (72h): ${deadline.toISOString()}` },
    { step: 4, do: 'Tell affected users plainly: what leaked, what you did, what they should do.' },
    { step: 5, do: `Fix the root cause, then thank whoever reported it (${contact}).` },
  ];
}
