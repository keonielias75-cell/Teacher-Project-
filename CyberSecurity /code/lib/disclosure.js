/**
 * disclosure.js: from research note: bug_bounty_abuse_defense.md
 *
 *  - security.txt (RFC 9116, 2022): only Contact and Expires are required.
 *    Facebook, Google, Discord, Snapchat and LinkedIn publish one. X's EXPIRED on
 *    1 Jan 2024, so this code refuses to build an expired file and warns early.
 *  - Snapchat 2014: researchers warned 4 months before the leak. Have a channel and use it.
 *  - Cloudflare Turnstile on sign-up forms. "The server must verify the token."
 */

/**
 * Build the text for /.well-known/security.txt
 * @param {{ contact: string|string[], expires: Date, policy?: string, acknowledgments?: string,
 *           preferredLanguages?: string, canonical?: string }} o
 */
export function buildSecurityTxt(o, now = new Date()) {
  const contacts = [].concat(o.contact || []);
  if (!contacts.length) throw new Error('security.txt needs at least one Contact (mailto: or https:)');
  for (const c of contacts) {
    if (!/^(mailto:|https:\/\/|tel:)/.test(c)) throw new Error(`Contact must start with mailto:, https:// or tel: (got "${c}")`);
  }
  if (!(o.expires instanceof Date) || isNaN(o.expires)) throw new Error('security.txt needs an Expires date');
  if (o.expires <= now) throw new Error('Expires is in the past. X/Twitter\'s file expired in 2024; don\'t repeat it');
  const oneYear = 365 * 24 * 3600e3;
  if (o.expires - now > oneYear) throw new Error('RFC 9116 recommends Expires less than a year away');

  const lines = contacts.map((c) => `Contact: ${c}`);
  lines.push(`Expires: ${o.expires.toISOString().replace(/\.\d{3}Z$/, 'Z')}`);
  if (o.policy) lines.push(`Policy: ${o.policy}`);
  if (o.acknowledgments) lines.push(`Acknowledgments: ${o.acknowledgments}`);
  if (o.preferredLanguages) lines.push(`Preferred-Languages: ${o.preferredLanguages}`);
  if (o.canonical) lines.push(`Canonical: ${o.canonical}`);
  return lines.join('\n') + '\n';
}

/**
 * Check an existing security.txt (yours or someone else's).
 * @returns {{ ok: boolean, problems: string[], warnings: string[], expires?: Date }}
 */
export function checkSecurityTxt(text, now = new Date()) {
  const problems = [];
  const warnings = [];
  if (/^\s*<(!doctype|html)/i.test(text)) {
    return { ok: false, problems: ['This is an HTML page, not a security.txt file (TikTok had this problem in Dec 2026).'], warnings };
  }
  const fields = text.split(/\r?\n/).filter((l) => l && !l.startsWith('#')).map((l) => {
    const i = l.indexOf(':');
    return [l.slice(0, i).trim().toLowerCase(), l.slice(i + 1).trim()];
  });
  if (!fields.some(([k]) => k === 'contact')) problems.push('Missing required "Contact:" field.');
  const exp = fields.filter(([k]) => k === 'expires');
  let expires;
  if (exp.length !== 1) problems.push('Must have exactly one "Expires:" field.');
  else {
    expires = new Date(exp[0][1]);
    if (isNaN(expires)) problems.push('Expires is not a valid date.');
    else if (expires <= now) problems.push(`Expired on ${expires.toISOString().slice(0, 10)}.`);
    else if (expires - now < 30 * 24 * 3600e3) warnings.push('Expires in less than 30 days. Renew it soon.');
  }
  return { ok: problems.length === 0, problems, warnings, expires };
}

/**
 * Verify a Cloudflare Turnstile token on the server (the browser's word is not enough).
 * Secret comes from an env variable. Returns false on any network error ("fail closed").
 */
export async function verifyTurnstile(token, remoteIp, {
  secret = process.env.TURNSTILE_SECRET, fetchFn = globalThis.fetch,
} = {}) {
  if (!secret) throw new Error('TURNSTILE_SECRET is not set');
  if (typeof token !== 'string' || !token || token.length > 2048) return false;
  try {
    const res = await fetchFn('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      body: new URLSearchParams({ secret, response: token, ...(remoteIp ? { remoteip: remoteIp } : {}) }),
      signal: AbortSignal.timeout(5000),
    });
    const data = await res.json();
    return data.success === true;
  } catch {
    return false;
  }
}

/** A friendly honeypot: a hidden form field humans never fill in, but simple bots do. */
export function isHoneypotTripped(body, field = 'website') {
  return typeof body?.[field] === 'string' && body[field].trim() !== '';
}
