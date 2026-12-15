/* =====================================================================
   Instagram API with Instagram Login (Business & Creator accounts)
   Docs: https://developers.facebook.com/docs/instagram-platform
   - Base URL: https://graph.instagram.com/<version>/
   - Only Business or Creator accounts work. The old "Basic Display API"
     for personal accounts was shut down in December 2024.
   - Auth: an Instagram user access token (scopes like
     instagram_business_basic, instagram_business_content_publish).
   - Publishing is two steps: create a media container, then publish it.
   - Limit: 100 API-published posts per account per rolling 24 hours
     (a carousel counts as one). Check with getPublishingLimit().
   ===================================================================== */
'use strict';

const { buildUrl, requestJson } = require('./http');

const IG_VERSION = 'v26.0';

class InstagramClient {
  /**
   * @param {object} opts
   * @param {string} opts.accessToken  Instagram user access token
   * @param {string} [opts.version]    API version, default v26.0
   */
  constructor({ accessToken, version = IG_VERSION, fetchImpl } = {}) {
    if (!accessToken) throw new Error('InstagramClient needs an accessToken');
    this.accessToken = accessToken;
    this.base = `https://graph.instagram.com/${version}/`;
    this.fetchImpl = fetchImpl;
  }

  async get(path, params = {}) {
    const url = buildUrl(this.base, path, { ...params, access_token: this.accessToken });
    return (await requestJson('Instagram', url, {}, { fetchImpl: this.fetchImpl })).body;
  }

  async post(path, params = {}) {
    const filled = Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== '');
    const body = new URLSearchParams({ ...Object.fromEntries(filled), access_token: this.accessToken });
    const url = buildUrl(this.base, path);
    return (await requestJson('Instagram', url, { method: 'POST', body }, { fetchImpl: this.fetchImpl })).body;
  }

  /** The logged-in account: id, username, type and post count. */
  getProfile(fields = 'user_id,username,account_type,media_count') {
    return this.get('me', { fields });
  }

  /** The account's recent posts. Returns { data: [...], paging }. */
  getMedia({ limit = 10 } = {}) {
    return this.get('me/media', {
      fields: 'id,caption,media_type,media_url,permalink,timestamp',
      limit,
    });
  }

  /** How many posts the account has published through the API in the last 24 h. */
  getPublishingLimit(igUserId) {
    return this.get(`${igUserId}/content_publishing_limit`, { fields: 'config,quota_usage' });
  }

  /**
   * Publish one photo. imageUrl must be a public https:// link to a JPEG
   * (Instagram's servers download it). Waits until the container is ready.
   */
  async publishPhoto(igUserId, { imageUrl, caption } = {}, { pollMs = 3000, maxPolls = 20 } = {}) {
    if (!/^https:\/\//.test(imageUrl || '')) throw new Error('publishPhoto needs a public https:// imageUrl');

    // Step 1: create the media container.
    const container = await this.post(`${igUserId}/media`, { image_url: imageUrl, caption });

    // Step 2: wait until Instagram has finished processing it.
    for (let i = 0; i < maxPolls; i++) {
      const { status_code: status } = await this.get(container.id, { fields: 'status_code' });
      if (status === 'FINISHED') break;
      if (status === 'ERROR' || status === 'EXPIRED') throw new Error(`Instagram could not process the image (status ${status})`);
      if (i === maxPolls - 1) throw new Error('Timed out waiting for Instagram to process the image');
      await new Promise((r) => setTimeout(r, pollMs));
    }

    // Step 3: publish it.
    return this.post(`${igUserId}/media_publish`, { creation_id: container.id });
  }
}

module.exports = { InstagramClient, IG_VERSION };
