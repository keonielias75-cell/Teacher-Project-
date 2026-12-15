/* =====================================================================
   Shared helper for the social media API clients.
   Runs in Node.js 18+ (uses the built-in fetch). Keep these clients on a
   server: they use secret tokens that must never be sent to a browser.
   ===================================================================== */
'use strict';

class ApiError extends Error {
  constructor(service, status, message, details) {
    super(`${service} API error (${status}): ${message}`);
    this.name = 'ApiError';
    this.service = service;
    this.status = status;
    this.details = details;
  }
}

/** Build a URL with query parameters, skipping empty values. */
function buildUrl(base, path, params = {}) {
  const url = new URL(path.replace(/^\//, ''), base.endsWith('/') ? base : base + '/');
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== '') url.searchParams.set(key, String(value));
  }
  return url;
}

/**
 * fetch() wrapper: sends the request, parses JSON, turns errors into ApiError,
 * and retries once after a short wait when the service says "too many requests" (429).
 */
async function requestJson(service, url, options = {}, { retries = 1, fetchImpl = globalThis.fetch } = {}) {
  for (let attempt = 0; ; attempt++) {
    const res = await fetchImpl(url, options);
    const text = await res.text();
    let body;
    try { body = text ? JSON.parse(text) : {}; } catch { body = { raw: text }; }

    if (res.status === 429 && attempt < retries) {
      const wait = Math.min(Number(res.headers.get('retry-after')) || 2, 30);
      await new Promise((r) => setTimeout(r, wait * 1000));
      continue;
    }
    if (!res.ok || body.error) {
      const err = body.error || {};
      const message = (typeof err === 'object' ? err.message : err) || body.message || res.statusText || 'Request failed';
      throw new ApiError(service, res.status, message, body);
    }
    return { body, headers: res.headers };
  }
}

/** Read a required environment variable, with a clear message if it is missing. */
function requireEnv(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Missing environment variable ${name}. Copy API/.env.example to API/.env and fill it in.`);
  return value;
}

module.exports = { ApiError, buildUrl, requestJson, requireEnv };
