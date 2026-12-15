/* =====================================================================
   Reddit Data API client (read-only, "application only" OAuth)
   Docs: https://www.reddit.com/dev/api  ·  https://github.com/reddit-archive/reddit/wiki/OAuth2
   - Token URL:  https://www.reddit.com/api/v1/access_token
   - API URL:    https://oauth.reddit.com/
   - Auth: client id + secret from https://www.reddit.com/prefs/apps, using
     the client_credentials grant. Tokens last about 1 hour.
   - Reddit requires a unique, descriptive User-Agent, e.g.
     "web:teacher-project:v1.0 (by /u/yourname)". Generic ones get blocked.
   - Free tier: about 100 requests per minute per client id. Every reply
     carries X-Ratelimit-Remaining / -Used / -Reset headers, tracked below.
   - Access is approval-based: register your app and follow Reddit's
     Responsible Builder Policy. Commercial use needs a contract.
   ===================================================================== */
'use strict';

const { buildUrl, requestJson } = require('./http');

class RedditClient {
  /**
   * @param {object} opts
   * @param {string} opts.clientId
   * @param {string} opts.clientSecret
   * @param {string} opts.userAgent  e.g. "web:teacher-project:v1.0 (by /u/yourname)"
   */
  constructor({ clientId, clientSecret, userAgent, fetchImpl } = {}) {
    if (!clientId || !clientSecret) throw new Error('RedditClient needs clientId and clientSecret');
    if (!userAgent) throw new Error('RedditClient needs a descriptive userAgent (Reddit blocks generic ones)');
    this.clientId = clientId;
    this.clientSecret = clientSecret;
    this.userAgent = userAgent;
    this.fetchImpl = fetchImpl;
    this.token = null;
    this.tokenExpires = 0;
    this.rateLimit = { remaining: null, used: null, resetSeconds: null };
  }

  /** Get (or reuse) an application-only access token. */
  async getToken() {
    if (this.token && Date.now() < this.tokenExpires - 60_000) return this.token;
    const basic = Buffer.from(`${this.clientId}:${this.clientSecret}`).toString('base64');
    const { body } = await requestJson('Reddit', 'https://www.reddit.com/api/v1/access_token', {
      method: 'POST',
      headers: { Authorization: `Basic ${basic}`, 'User-Agent': this.userAgent },
      body: new URLSearchParams({ grant_type: 'client_credentials' }),
    }, { fetchImpl: this.fetchImpl });
    this.token = body.access_token;
    this.tokenExpires = Date.now() + (body.expires_in || 3600) * 1000;
    return this.token;
  }

  async get(path, params = {}) {
    // Wait out the window if we've used up our requests.
    if (this.rateLimit.remaining !== null && this.rateLimit.remaining < 1 && this.rateLimit.resetSeconds) {
      await new Promise((r) => setTimeout(r, this.rateLimit.resetSeconds * 1000));
    }
    const token = await this.getToken();
    const url = buildUrl('https://oauth.reddit.com/', path, { raw_json: 1, ...params });
    const { body, headers } = await requestJson('Reddit', url, {
      headers: { Authorization: `Bearer ${token}`, 'User-Agent': this.userAgent },
    }, { fetchImpl: this.fetchImpl });
    this.rateLimit = {
      remaining: headers.get('x-ratelimit-remaining') !== null ? Number(headers.get('x-ratelimit-remaining')) : null,
      used: headers.get('x-ratelimit-used') !== null ? Number(headers.get('x-ratelimit-used')) : null,
      resetSeconds: headers.get('x-ratelimit-reset') !== null ? Number(headers.get('x-ratelimit-reset')) : null,
    };
    return body;
  }

  /** Turn Reddit's "Listing" format into a simple array of posts. */
  static simplifyPosts(listing) {
    return (listing.data && listing.data.children || []).map(({ data: p }) => ({
      id: p.id,
      title: p.title,
      author: p.author,
      subreddit: p.subreddit,
      score: p.score,
      comments: p.num_comments,
      url: `https://www.reddit.com${p.permalink}`,
      created: new Date(p.created_utc * 1000).toISOString(),
    }));
  }

  /** Info about a subreddit (name, title, subscriber count…). */
  async getSubreddit(name) {
    const { data } = await this.get(`r/${encodeURIComponent(name)}/about`);
    return { name: data.display_name, title: data.title, subscribers: data.subscribers, description: data.public_description };
  }

  /** Posts from a subreddit. sort: hot | new | top | rising. after: paging cursor. */
  async getPosts(subreddit, { sort = 'hot', limit = 10, after, time } = {}) {
    if (!['hot', 'new', 'top', 'rising'].includes(sort)) throw new Error(`Unknown sort "${sort}"`);
    const listing = await this.get(`r/${encodeURIComponent(subreddit)}/${sort}`, { limit, after, t: time });
    return { posts: RedditClient.simplifyPosts(listing), after: listing.data.after };
  }

  /** Search posts, across Reddit or inside one subreddit. */
  async search(query, { subreddit, sort = 'relevance', limit = 10 } = {}) {
    const path = subreddit ? `r/${encodeURIComponent(subreddit)}/search` : 'search';
    const listing = await this.get(path, { q: query, sort, limit, restrict_sr: subreddit ? 1 : undefined });
    return { posts: RedditClient.simplifyPosts(listing), after: listing.data.after };
  }
}

module.exports = { RedditClient };
