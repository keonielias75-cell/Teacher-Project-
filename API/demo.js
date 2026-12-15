/* =====================================================================
   Try the APIs:   npm run demo      (or: node API/demo.js)
   Works with no setup at all:
   1. SafeScan API: scans the built-in sample project and prints the report.
   2. Facebook / Instagram / Reddit clients: use your real keys from
      API/.env when you have them. Without keys they run against SAMPLE
      data (clearly marked), so you can still see every client working.
   ===================================================================== */
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { FacebookClient } = require('./facebook');
const { InstagramClient } = require('./instagram');
const { RedditClient } = require('./reddit');
const { scan, validateScanBody } = require('./server');
const { SAMPLE_FILES } = require('../index.js');

// Load API/.env if it exists. A missing file is fine: no crash, we use sample data.
const ENV_FILE = path.join(__dirname, '.env');
if (fs.existsSync(ENV_FILE)) process.loadEnvFile(ENV_FILE);

/* ---------- sample data for when no keys are set (nothing is sent anywhere) ---------- */
function sampleFetch(url) {
  const u = new URL(url);
  const p = u.pathname;
  const json = (body, headers = {}) => Promise.resolve(new Response(JSON.stringify(body), { status: 200, headers }));
  if (u.host === 'graph.facebook.com') {
    if (p.endsWith('/me')) return json({ id: '1000001', name: 'Sample User' });
    if (p.endsWith('/posts')) return json({ data: [
      { id: '1_1', created_time: '2026-12-08T10:00:00+0000', message: 'Welcome to our sample Page!' },
      { id: '1_2', created_time: '2026-12-07T16:30:00+0000', message: 'Tip: turn on two-factor login today.' },
    ] });
  }
  if (u.host === 'graph.instagram.com') {
    if (p.endsWith('/me')) return json({ user_id: '17841400000000', username: 'sample_creator', account_type: 'BUSINESS', media_count: 42 });
    if (p.endsWith('/me/media')) return json({ data: [
      { id: 'm1', media_type: 'IMAGE', timestamp: '2026-12-08T09:00:00+0000', permalink: 'https://www.instagram.com/p/SAMPLE1/' },
      { id: 'm2', media_type: 'VIDEO', timestamp: '2026-12-06T18:00:00+0000', permalink: 'https://www.instagram.com/p/SAMPLE2/' },
    ] });
    if (p.endsWith('/content_publishing_limit')) return json({ data: [{ quota_usage: 3, config: { quota_total: 100, quota_duration: 86400 } }] });
  }
  if (u.host === 'www.reddit.com' && p === '/api/v1/access_token') return json({ access_token: 'sample', expires_in: 3600 });
  if (u.host === 'oauth.reddit.com') {
    const rate = { 'x-ratelimit-remaining': '99', 'x-ratelimit-used': '1', 'x-ratelimit-reset': '540' };
    if (p.endsWith('/about')) return json({ data: { display_name: 'learnprogramming', title: 'Learn Programming', subscribers: 4200000, public_description: 'A subreddit for all questions related to programming.' } }, rate);
    return json({ data: { after: null, children: [
      { data: { id: 'a1', title: 'How I finally understood recursion', author: 'sample1', subreddit: 'learnprogramming', score: 812, num_comments: 64, permalink: '/r/learnprogramming/comments/a1/', created_utc: 1765180800 } },
      { data: { id: 'a2', title: 'Never put API keys in your frontend code', author: 'sample2', subreddit: 'learnprogramming', score: 655, num_comments: 41, permalink: '/r/learnprogramming/comments/a2/', created_utc: 1765094400 } },
    ] } }, rate);
  }
  return Promise.resolve(new Response(JSON.stringify({ error: { message: 'Unknown sample route ' + p } }), { status: 404 }));
}

async function section(name, keysSet, fn) {
  console.log(`\n=== ${name} ${keysSet ? '(LIVE, using your keys)' : '(SAMPLE data: no keys in API/.env yet)'} ===`);
  try { await fn(keysSet ? undefined : sampleFetch); } catch (err) { console.log('Error:', err.message); }
}

(async () => {
  const env = process.env;

  console.log('=== SafeScan API (no keys needed) ===');
  const report = scan(validateScanBody({ files: SAMPLE_FILES }));
  console.log(`Scanned ${report.files.length} files → score ${report.score}/100, grade ${report.grade} (${report.label})`);
  console.log('Issues:', Object.entries(report.counts).map(([k, v]) => `${v} ${k}`).join(', '));
  for (const f of report.files) for (const x of f.findings.filter((y) => y.sev === 'critical')) console.log(`- [critical] ${f.name}:${x.line}  ${x.title}`);

  await section('Facebook', !!env.FACEBOOK_ACCESS_TOKEN, async (fetchImpl) => {
    const fb = new FacebookClient({ accessToken: env.FACEBOOK_ACCESS_TOKEN || 'sample', appSecret: env.FACEBOOK_APP_SECRET, fetchImpl });
    console.log('Logged in as:', await fb.getMe());
    const pageId = env.FACEBOOK_PAGE_ID || (fetchImpl ? 'sample-page' : '');
    if (pageId) {
      const posts = await fb.getPagePosts(pageId, { limit: 3 });
      for (const p of posts.data) console.log('-', p.created_time, (p.message || '').slice(0, 60));
    }
  });

  await section('Instagram', !!env.INSTAGRAM_ACCESS_TOKEN, async (fetchImpl) => {
    const ig = new InstagramClient({ accessToken: env.INSTAGRAM_ACCESS_TOKEN || 'sample', fetchImpl });
    const me = await ig.getProfile();
    console.log(`@${me.username} (${me.account_type}) · ${me.media_count} posts`);
    const media = await ig.getMedia({ limit: 3 });
    for (const m of media.data) console.log('-', m.timestamp, m.media_type, m.permalink);
    const quota = ((await ig.getPublishingLimit(me.user_id)).data || [])[0];
    if (quota) console.log(`Publishing quota: ${quota.quota_usage}/${quota.config.quota_total} posts in 24 h`);
  });

  await section('Reddit', !!(env.REDDIT_CLIENT_ID && env.REDDIT_CLIENT_SECRET), async (fetchImpl) => {
    const reddit = new RedditClient({
      clientId: env.REDDIT_CLIENT_ID || 'sample',
      clientSecret: env.REDDIT_CLIENT_SECRET || 'sample',
      userAgent: env.REDDIT_USER_AGENT || 'script:teacher-project-demo:v1.0',
      fetchImpl,
    });
    console.log(await reddit.getSubreddit('learnprogramming'));
    const { posts } = await reddit.getPosts('learnprogramming', { sort: 'top', time: 'week', limit: 3 });
    for (const p of posts) console.log(`- [${p.score}] ${p.title}`);
    console.log('Rate limit:', reddit.rateLimit);
  });

  if (!env.FACEBOOK_ACCESS_TOKEN && !env.INSTAGRAM_ACCESS_TOKEN && !env.REDDIT_CLIENT_ID) {
    console.log('\nTo use real accounts: copy API/.env.example to API/.env, fill in your keys, then run npm run demo again.');
  }
})();
