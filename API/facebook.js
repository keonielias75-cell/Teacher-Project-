/* =====================================================================
   Facebook Graph API client (Facebook Pages)
   Docs: https://developers.facebook.com/docs/graph-api
   - Base URL: https://graph.facebook.com/<version>/
   - Latest version (July 2026): v26.0. v21.0 is removed on 21 Jan 2027.
   - Auth: an access token. Reading/posting on a Page needs a *Page* access
     token with pages_read_engagement / pages_manage_posts permissions.
   - appsecret_proof (HMAC-SHA256 of the token with your app secret) is sent
     when an app secret is given; Meta recommends it for server calls.
   ===================================================================== */
'use strict';

const crypto = require('node:crypto');
const { buildUrl, requestJson } = require('./http');

const GRAPH_VERSION = 'v26.0';

class FacebookClient {
  /**
   * @param {object} opts
   * @param {string} opts.accessToken  User or Page access token
   * @param {string} [opts.appSecret]  App secret, used to sign calls (appsecret_proof)
   * @param {string} [opts.version]    Graph API version, default v26.0
   */
  constructor({ accessToken, appSecret, version = GRAPH_VERSION, fetchImpl } = {}) {
    if (!accessToken) throw new Error('FacebookClient needs an accessToken');
    this.accessToken = accessToken;
    this.appSecret = appSecret;
    this.base = `https://graph.facebook.com/${version}/`;
    this.fetchImpl = fetchImpl;
  }

  authParams() {
    const params = { access_token: this.accessToken };
    if (this.appSecret) {
      params.appsecret_proof = crypto.createHmac('sha256', this.appSecret).update(this.accessToken).digest('hex');
    }
    return params;
  }

  async get(path, params = {}) {
    const url = buildUrl(this.base, path, { ...params, ...this.authParams() });
    return (await requestJson('Facebook', url, {}, { fetchImpl: this.fetchImpl })).body;
  }

  async post(path, params = {}) {
    // Send the token in the body, not the URL, so it doesn't end up in logs.
    const filled = Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== '');
    const body = new URLSearchParams({ ...Object.fromEntries(filled), ...this.authParams() });
    const url = buildUrl(this.base, path);
    return (await requestJson('Facebook', url, { method: 'POST', body }, { fetchImpl: this.fetchImpl })).body;
  }

  /** Who the token belongs to. */
  getMe(fields = 'id,name') {
    return this.get('me', { fields });
  }

  /** Pages the user manages (each comes with its own Page access token). */
  getMyPages() {
    return this.get('me/accounts', { fields: 'id,name,category,access_token' });
  }

  /** Basic info about a Page. */
  getPage(pageId, fields = 'id,name,about,fan_count,link') {
    return this.get(pageId, { fields });
  }

  /** Latest posts on a Page. Returns { data: [...], paging }. */
  getPagePosts(pageId, { limit = 10 } = {}) {
    return this.get(`${pageId}/posts`, { fields: 'id,message,created_time,permalink_url', limit });
  }

  /** Publish a text post (optionally with a link) to a Page. Needs a Page token. */
  publishPagePost(pageId, { message, link } = {}) {
    if (!message && !link) throw new Error('publishPagePost needs a message or a link');
    return this.post(`${pageId}/feed`, { message, link });
  }

  /** Follow paging.next links to collect up to maxItems results. */
  async getAll(firstPage, maxItems = 100) {
    const items = [...(firstPage.data || [])];
    let next = firstPage.paging && firstPage.paging.next;
    while (next && items.length < maxItems) {
      // Meta's "next" links don't carry appsecret_proof, so sign each page again
      // (otherwise page 2+ fails when "Require App Secret" is on).
      const url = new URL(next);
      for (const [key, value] of Object.entries(this.authParams())) url.searchParams.set(key, value);
      const { body } = await requestJson('Facebook', url, {}, { fetchImpl: this.fetchImpl });
      items.push(...(body.data || []));
      next = body.paging && body.paging.next;
    }
    return items.slice(0, maxItems);
  }
}

module.exports = { FacebookClient, GRAPH_VERSION };
