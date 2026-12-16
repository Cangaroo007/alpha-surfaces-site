const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const cloudinary = require('cloudinary').v2;
const Anthropic = require('@anthropic-ai/sdk');
const OpenAI = require('openai');
const { GoogleGenerativeAI } = require('@google/generative-ai');

const versions = require('./lib/versions');
const { initDB, saveSubmission, saveSubscriber, unsubscribeEmail, pool } = require('./db');
const notifications = require('./notifications');
const { notifyOrderSample, notifyContact, notifySubscribe, sendTestForForm, sendDailyDigest, generateWeeklyReport, readSettings: readNotifSettings, writeSettings: writeNotifSettings, notifyNewSubmission, checkAndSendTimeAlert } = notifications;
const formFallbackQueue = require('./form-fallback-queue');
const { scheduleAutoTracker } = require('./auto-time-tracker');
// Track I: typed-form insert helper. Loaded statically (the require below
// mounts routes; this property is attached to the module.exports object).
const { insertTypedSubmission } = require('./projects-routes');
// Pipedrive integration — best-effort sync of public form submits into the
// Pipedrive Leads Inbox (forms → HOT leads). All calls are wrapped so a
// Pipedrive outage can't fail the form response.
const pipedrive = require('./pipedrive');
// Fire-and-forget mirror of website engagement into RoadRunner (CRM). Gated on
// ROADRUNNER_INGEST_URL + ROADRUNNER_API_KEY; off (no-op) when either is unset.
const roadrunner = require('./roadrunner');
const cmsCore = require('./cms-core');

const app = express();
const PORT = process.env.PORT || 3000;

// Railway terminates HTTPS at one upstream proxy and forwards via HTTP with
// X-Forwarded-For. express-rate-limit@8 throws ERR_ERL_UNEXPECTED_X_FORWARDED_FOR
// unless we declare the proxy trust depth — set to 1 (single hop).
app.set('trust proxy', 1);

// ─── Config ───
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'alpha2025';
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
formFallbackQueue.setQueueDir(process.env.FORM_FALLBACK_DIR || path.join(DATA_DIR, 'form-fallback-queue'));
const CONTENT_FILE = path.join(DATA_DIR, 'content.json');
const KEYS_FILE = path.join(DATA_DIR, 'keys.json');
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const BEHOLD_FEED_URL =
  (process.env.RAILWAY_ENVIRONMENT_NAME === 'production'
    ? process.env.BEHOLD_FEED_URL_PRODUCTION
    : process.env.BEHOLD_FEED_URL_STAGING)
  || process.env.BEHOLD_FEED_URL || '';
const IG_TTL = 15 * 60 * 1000;
let igCache = { at: 0, posts: [] };

// ─── API Keys Management ───
const KEY_NAMES = [
  'anthropic', 'openai', 'google', 'xai', 'runway',
  'cloudinary_cloud_name', 'cloudinary_api_key', 'cloudinary_api_secret'
];

const ENV_MAP = {
  anthropic: 'ANTHROPIC_API_KEY',
  openai: 'OPENAI_API_KEY',
  google: 'GOOGLE_AI_API_KEY',
  xai: 'XAI_API_KEY',
  runway: 'RUNWAY_API_KEY',
  cloudinary_cloud_name: 'CLOUDINARY_CLOUD_NAME',
  cloudinary_api_key: 'CLOUDINARY_API_KEY',
  cloudinary_api_secret: 'CLOUDINARY_API_SECRET',
};

let KEYS = {};
let keysFromFile = {};

function loadKeys() {
  // Start with empty keys
  const merged = {};
  for (const k of KEY_NAMES) merged[k] = '';

  // Load from keys.json if it exists
  try {
    if (fs.existsSync(KEYS_FILE)) {
      keysFromFile = JSON.parse(fs.readFileSync(KEYS_FILE, 'utf8'));
      for (const k of KEY_NAMES) {
        if (keysFromFile[k]) merged[k] = keysFromFile[k];
      }
    }
  } catch (err) {
    console.error('Failed to load keys.json:', err.message);
  }

  // Env vars take priority
  for (const k of KEY_NAMES) {
    const envName = ENV_MAP[k];
    if (process.env[envName]) merged[k] = process.env[envName];
  }

  KEYS = merged;
}

function saveKeys() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(KEYS_FILE, JSON.stringify(keysFromFile, null, 2));
}

function getKeySource(keyName) {
  const envName = ENV_MAP[keyName];
  if (process.env[envName] && process.env[envName] === KEYS[keyName]) return 'env';
  if (keysFromFile[keyName] && keysFromFile[keyName] === KEYS[keyName]) return 'admin';
  return null;
}

function maskKey(value) {
  if (!value) return null;
  if (value.length < 12) return '••••••••';
  return value.substring(0, 6) + '••••••••' + value.substring(value.length - 4);
}

// Load keys on startup
loadKeys();

// ─── Cloudinary ───
function configureCloudinary() {
  cloudinary.config({
    cloud_name: KEYS.cloudinary_cloud_name,
    api_key: KEYS.cloudinary_api_key,
    api_secret: KEYS.cloudinary_api_secret,
  });
}
configureCloudinary();

// ─── Multer (memory storage) ───
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 5 * 1024 * 1024 } });

// Active sessions (in-memory, resets on restart)
const sessions = new Map();

let dbReady = false;
let dbInitPromise = null;
async function ensureDatabaseReady() {
  if (dbReady) return true;
  if (!dbInitPromise) {
    dbInitPromise = (async () => {
      await initDB();
      await cmsCore.initCms({ pool });
      dbReady = true;
      return true;
    })();
  }
  try {
    return await dbInitPromise;
  } catch (err) {
    dbInitPromise = null;
    throw err;
  }
}

// ─── Outreach tracking receiver (MUST be registered before express.json) ───
// Receiver for landing-page-tracker.js sendBeacon pings. Registered ahead
// of the global express.json() so body-parser never sees the request —
// production logs showed double-encoded payloads (""{\"pid\":...}"") that
// crashed body-parser with a strict-JSON SyntaxError, killing the response
// before the route handler could run. express.raw() hands us the untouched
// Buffer; we parse it here ourselves with a defensive single-layer
// stringification unwrap. Failures are swallowed (200) so a flaky tracking
// write never breaks the page experience.
app.post('/api/tracking/landing-page',
  express.raw({ type: '*/*', limit: '1mb' }),
  async (req, res) => {
    try {
      let raw = req.body;
      if (Buffer.isBuffer(raw)) raw = raw.toString('utf-8');
      if (typeof raw === 'string') raw = raw.trim();

      // Defensive: strip one layer of stringification if upstream
      // double-encoded the body (e.g. ""{\"pid\":...}"" → {"pid":...}).
      if (typeof raw === 'string' && raw.startsWith('"') && raw.endsWith('"')) {
        try { raw = JSON.parse(raw); } catch (e) { /* not double-wrapped */ }
      }

      const data = typeof raw === 'string' ? JSON.parse(raw) : (raw || {});
      const { pid, campaign, am_email, page,
              duration_seconds, max_scroll_pct, cta_clicks,
              referrer, user_agent } = data;
      if (!pid || !page) return res.sendStatus(400);

      await pool.query(
        `INSERT INTO landing_page_views
           (prospect_id, campaign, am_email, page_path, duration_seconds,
            max_scroll_pct, cta_clicks, referrer, user_agent, viewed_date, viewed_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, CURRENT_DATE, NOW())
         ON CONFLICT (prospect_id, page_path, viewed_date)
         DO UPDATE SET
           duration_seconds = GREATEST(landing_page_views.duration_seconds, EXCLUDED.duration_seconds),
           max_scroll_pct   = GREATEST(landing_page_views.max_scroll_pct,   EXCLUDED.max_scroll_pct),
           cta_clicks       = landing_page_views.cta_clicks || EXCLUDED.cta_clicks`,
        [pid, campaign || null, am_email || null, page,
         Number(duration_seconds) || 0, Number(max_scroll_pct) || 0,
         JSON.stringify(Array.isArray(cta_clicks) ? cta_clicks : []),
         referrer || null, user_agent || null]
      );

      // Promote send status from 'sent' → 'clicked' on first view. Don't
      // demote already-converted sends.
      await pool.query(
        `UPDATE outreach_sends
           SET status = 'clicked'
         WHERE prospect_id = $1 AND status = 'sent'`,
        [pid]
      );

      // Mirror this engagement into RoadRunner (CRM). Fire-and-forget: never
      // awaited and self-swallows errors, so it can't delay or break the page.
      roadrunner.forwardEngagement({
        pid, campaign, am_email, page,
        duration_seconds, max_scroll_pct, cta_clicks, referrer
      }).catch(() => {});

      res.sendStatus(200);
    } catch (err) {
      console.error('[tracking] landing-page error:', err.message);
      res.sendStatus(200);
    }
  }
);

// ─── Middleware ───
// verify keeps the first 200 bytes of every JSON body. body-parser's own
// error says only "not valid JSON" — it names neither the caller nor the
// route — so without this a malformed POST is untraceable.
app.use(express.json({
  limit: '25mb',
  verify: (req, _res, buf) => {
    if (buf && buf.length) req.rawBodyHead = buf.slice(0, 200).toString('utf8');
  }
}));

// A malformed body is the client's mistake, not ours. Log who sent it and
// what they sent, answer 400, and keep it out of the default handler, which
// dumps a stack with no request on it. Anything else is passed straight on.
app.use((err, req, res, next) => {
  if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
    console.error('[bad-json] %s %s ct=%s ip=%s head=%j',
      req.method,
      req.originalUrl,
      req.headers['content-type'] || '-',
      req.headers['x-forwarded-for'] || req.ip || '-',
      req.rawBodyHead || '');
    return res.status(400).json({ error: 'Invalid JSON body' });
  }
  return next(err);
});
app.use(cookieParser());
app.use(helmet());
app.use(
  helmet.contentSecurityPolicy({
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: [
        "'self'", "'unsafe-inline'", "'unsafe-eval'",
        "https://cdn.jsdelivr.net", "https://online.flippingbook.com", "https://d33i2vgywgme2s.cloudfront.net",
        "https://www.googletagmanager.com", "https://www.google-analytics.com",
        "https://www.clarity.ms", "https://*.clarity.ms",
        "https://connect.facebook.net"
      ],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com", "https://online.flippingbook.com", "https://*.flippingbook.com"],
      imgSrc: [
        "'self'", "https://res.cloudinary.com", "https://behold.pictures", "https://*.behold.pictures", "data:",
        "https://online.flippingbook.com", "https://*.flippingbook.com",
        "https://www.google-analytics.com", "https://www.googletagmanager.com",
        "https://c.clarity.ms", "https://*.clarity.ms",
        "https://www.facebook.com"
      ],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      connectSrc: [
        "'self'", "https://online.flippingbook.com", "https://*.flippingbook.com",
        "https://www.google-analytics.com", "https://region1.google-analytics.com",
        "https://analytics.google.com",
        "https://www.clarity.ms", "https://c.clarity.ms", "https://d.clarity.ms",
        "https://*.clarity.ms",
        "https://roadrunner-api-staging.up.railway.app",
        "https://www.facebook.com", "https://connect.facebook.net"
      ],
      frameSrc: ["'self'", "https://online.flippingbook.com"],
      scriptSrcAttr: ["'unsafe-inline'"],
    },
  })
);
// Cache headers — public pages cached by Cloudflare (failover during outages)
app.use((req, res, next) => {
  const p = req.path;
  const isPublicAPI = p === '/api/public/stones' || p === '/api/public/collections' || p === '/api/public/instagram';
  const isAPI = p.startsWith('/api/') && !isPublicAPI;
  const isAdmin = p === '/admin' || p.startsWith('/admin/') || p.startsWith('/projects') || p === '/forms' || p === '/forms.html' || p.startsWith('/forms/');
  const isForm = ['/order-sample', '/enquiry', '/warranty', '/showroom-checkin', '/free-samples/order', '/discover/order', '/discover/enquire'].some(f => p.startsWith(f));
  // Partner ABM pages are low-traffic and edited repeatedly while a campaign is
  // being prepared. A 4-hour edge cache meant a corrected page kept serving the
  // old copy to anyone hitting the bare URL - incognito does not defeat the CDN.
  const isPartner = p === '/partners' || p.startsWith('/partners/');
  // Campaign builder pages (/c/<slug>): a minute at the edge so an approval
  // shows quickly; previews and the form steps are never cached.
  if (p.startsWith('/c/')) {
    if (req.query.preview || /\/(order|enquire)\/?$/.test(p)) res.set({ 'Cache-Control': 'no-cache, no-store, must-revalidate', 'Pragma': 'no-cache', 'Expires': '0' });
    else res.set({ 'Cache-Control': 'public, max-age=0, s-maxage=60, must-revalidate', 'Vary': 'Accept-Encoding' });
    return next();
  }

  if (isPartner) {
    res.set({ 'Cache-Control': 'public, max-age=0, s-maxage=60, must-revalidate', 'Vary': 'Accept-Encoding' });
    return next();
  }

  if (isAPI || isAdmin || isForm) {
    res.set({ 'Cache-Control': 'no-cache, no-store, must-revalidate', 'Pragma': 'no-cache', 'Expires': '0' });
  } else if (isPublicAPI) {
    res.set({ 'Cache-Control': 'public, max-age=300, s-maxage=3600', 'Vary': 'Accept-Encoding' });
  } else if (!p.includes('.') || p.endsWith('.html')) {
    res.set({ 'Cache-Control': 'public, max-age=14400, s-maxage=14400', 'Vary': 'Accept-Encoding' });
  }
  next();
});

app.get('/api/public/instagram', async (_req, res) => {
  try {
    if (BEHOLD_FEED_URL && Date.now() - igCache.at > IG_TTL) {
      const r = await fetch(BEHOLD_FEED_URL);
      if (r.ok) {
        const data = await r.json();
        const source = Array.isArray(data.posts) ? data.posts : (Array.isArray(data) ? data : []);
        const posts = source.slice(0, 4).map(p => ({
          permalink: p.permalink,
          caption: (p.caption || '').slice(0, 140),
          image: p.sizes?.medium?.mediaUrl || p.mediaUrl,
        }));
        igCache = { at: Date.now(), posts };
      }
    }
  } catch (e) {}
  res.set('Cache-Control', 'public, max-age=900');
  res.json(igCache.posts);
});

// ─── Shared footer partial (single source of truth) ───
// views/partials/footer.html is the canonical 4-column footer. Pages that opt
// in carry a `<!-- FOOTER -->` marker (left in place by scripts/strip-footer.js);
// the middleware below substitutes it on the way out. Pages without the marker
// (admin, kc, partner pages, catalog viewer, etc.) are served unchanged.
// Cached at startup — restart to pick up partial edits.
const PUBLIC_DIR = path.resolve(path.join(__dirname, 'public'));
const FOOTER_PARTIAL = fs.readFileSync(path.join(__dirname, 'views', 'partials', 'footer.html'), 'utf8');
const FOOTER_MARKER = '<!-- FOOTER -->';
const FAVICON_TAGS = [
  '<link rel="icon" type="image/png" sizes="32x32" href="/favicon-32.png?v=20260607b">',
  '<link rel="shortcut icon" href="/favicon.ico?v=20260607b">',
  '<link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png?v=20260607b">'
].join('\n');

function renderHtml(filePath) {
  let html = fs.readFileSync(filePath, 'utf8');
  if (!html.includes('rel="icon"') && html.includes('</head>')) {
    html = html.replace('</head>', FAVICON_TAGS + '\n</head>');
  }
  return html.includes(FOOTER_MARKER)
    ? html.replace(FOOTER_MARKER, FOOTER_PARTIAL)
    : html;
}

function sendHtml(res, filePath) {
  res.set('Content-Type', 'text/html; charset=utf-8');
  res.send(renderHtml(filePath));
}

// ─── /forms — deprecated, redirects into /projects?view=forms ───
// Forms are managed inside the project tracker. Keep the old URLs working, but
// avoid permanent/browser-cached redirects while staff bookmarks catch up.
app.get(['/forms', '/forms/', '/forms.html'], (req, res) => {
  res.redirect(302, '/projects?view=forms');
});
app.get(['/forms/reset', '/forms/reset.html'], (req, res) => {
  res.redirect(302, '/projects');
});

app.get(['/surfaces/oyster', '/surfaces/oyster.html'], (req, res) => {
  res.redirect(301, '/collections#collection-01');
});

// Intercept GET requests that resolve to a public/*.html file so the footer
// partial gets injected. Runs before express.static. Path traversal is
// blocked by ensuring the resolved path stays inside PUBLIC_DIR.
app.use((req, res, next) => {
  if (req.method !== 'GET' && req.method !== 'HEAD') return next();
  let urlPath = req.path;
  if (urlPath === '/') urlPath = '/index.html';
  if (!urlPath.endsWith('.html')) return next();
  const resolved = path.resolve(path.join(PUBLIC_DIR, urlPath));
  if (!resolved.startsWith(PUBLIC_DIR + path.sep)) return next();
  if (!fs.existsSync(resolved)) return next();
  return sendHtml(res, resolved);
});

app.use(express.static(path.join(__dirname, 'public')));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  message: { error: 'Too many login attempts. Please try again in 15 minutes.' },
});

// ─── Helpers ───
function loadContent() {
  try {
    return JSON.parse(fs.readFileSync(CONTENT_FILE, 'utf8'));
  } catch {
    const defaults = JSON.parse(fs.readFileSync(path.join(__dirname, 'config', 'defaults.json'), 'utf8'));
    saveContent(defaults);
    return defaults;
  }
}

function saveContent(data) {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(CONTENT_FILE, JSON.stringify(data, null, 2));
}

// Bound after projects-routes mounts (see ./projects-routes require call
// later in this file). Falls back to a no-op resolver until then so the
// closure below stays safe at import time.
let resolveProjectsUser = () => null;

function authMiddleware(req, res, next) {
  const token = req.cookies?.alpha_session;
  if (token && sessions.has(token)) return next();
  // Project-tracker super_admins are granted CMS access too — one login
  // covers /projects, /forms, and /admin.
  const pUser = resolveProjectsUser(req);
  if (pUser && pUser.role === 'super_admin' && !pUser.must_change_password) {
    req.user = pUser;
    return next();
  }
  res.status(401).json({ error: 'Unauthorized' });
}

// ─── Public Form API ───
function requestMeta(req, err) {
  return {
    ip: req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.ip || null,
    user_agent: req.headers['user-agent'] || null,
    referer: req.headers.referer || req.headers.referrer || null,
    original_error: err && err.message ? err.message : null,
    queued_at: new Date().toISOString()
  };
}

function fallbackReference(id) {
  return `FB-${String(id || crypto.randomUUID()).replace(/[^a-zA-Z0-9]/g, '').slice(0, 10).toUpperCase()}`;
}

function submissionName(fields = {}) {
  return fields.name
    || `${fields.first_name || ''} ${fields.last_name || ''}`.trim()
    || null;
}

function sampleInterest(fields = {}, sampleItems = []) {
  return fields.stone_interest
    || fields.stone_name
    || sampleItems.map(s => s && (s.name || s.slug)).filter(Boolean).join(', ')
    || null;
}

function buildNotificationSubmission(formType, fields = {}, sampleItems = [], id, reference, status = 'new') {
  return {
    id,
    form_type: formType,
    submitted_at: new Date().toISOString(),
    name: submissionName(fields),
    email: fields.email || null,
    phone: fields.phone || null,
    company: fields.company || null,
    stone_interest: sampleInterest(fields, sampleItems),
    message: fields.message || fields.special_instructions || fields.notes || null,
    postcode: fields.postcode || null,
    state: fields.state || null,
    store_location: fields.store_location || null,
    source: fields.source || null,
    consent: !!fields.consent,
    role: fields.i_am_a || fields.role || fields.type || null,
    reason: fields.reason || fields.enquiry_reason || null,
    street: fields.street || null,
    suburb: fields.suburb || null,
    unit: fields.unit || null,
    raw_data: fields,
    status,
    reference
  };
}

function notifySubmissionSafely(submission, label) {
  notifyNewSubmission(submission).catch(err =>
    console.error(`[notify] ${label} notification error:`, err.message)
  );
}

// Customer-facing confirmation for the two forms that have one. Separate from
// notifySubmissionSafely, which alerts staff — these go to the person who
// submitted. Never awaited and never rethrows: a mail failure must leave the
// submission itself untouched.
// The Meta campaign enquiry form (/discover/enquire, and campaign-builder pages
// /c/<slug>/enquire) posts to /api/contact as a Contact Enquiry. It promises a
// reply within 24 hours and the customer gets a receipt (Claire, 19 Oct 2026).
// Other Contact Enquiry forms (partner pages, the plain contact form) are unchanged.
function isCampaignEnquiry(formType, fields) {
  return formType === 'Contact Enquiry' &&
    /^\/(discover|c)\//.test(String((fields && fields.landing_page) || ''));
}

function notifyConfirmationSafely(formType, submission, sampleItems, reference, fields) {
  let send = null;
  if (formType === 'Sample Request') {
    send = notifications.sendSampleConfirmationEmail(submission, sampleItems, reference);
  } else if (formType === 'Warranty Activation') {
    send = notifications.sendWarrantyConfirmationEmail(submission, reference);
  } else if (formType === 'Enquiry' || isCampaignEnquiry(formType, fields)) {
    send = notifications.sendEnquiryConfirmationEmail(submission, reference);
  }
  if (send && typeof send.catch === 'function') {
    send.catch(err =>
      console.error(`[notify] ${formType} confirmation error:`, err && err.message)
    );
  }
}

function trackOutreachConversion(formType, fields, id) {
  const pid = fields.pid || null;
  const utmSource = fields.utm_source || null;
  if (!pid || utmSource !== 'landing_page') return;
  const conversionType = formType === 'Sample Request' ? 'sample_request'
    : formType === 'Enquiry' ? 'enquiry'
    : formType === 'Contact Enquiry' ? 'contact'
    : 'other';
  pool.query(
    `INSERT INTO outreach_conversions
       (prospect_id, outreach_send_id, form_submission_id, conversion_type)
     SELECT $1, (SELECT id FROM outreach_sends WHERE prospect_id = $1 ORDER BY sent_at DESC LIMIT 1),
            $2, $3`,
    [pid, id, conversionType]
  ).then(() =>
    pool.query(
      `UPDATE outreach_sends SET status = 'converted' WHERE prospect_id = $1`,
      [pid]
    )
  ).catch(err => console.error('[outreach] conversion log error:', err.message));

  // Mirror the conversion into RoadRunner (CRM). Fire-and-forget: self-swallows
  // errors so a RoadRunner outage never affects the form response.
  roadrunner.forwardConversion({
    pid,
    campaign: fields.utm_campaign || fields.campaign || null,
    account_manager: fields.utm_content || fields.am_email || null,
    page: fields.page || null,
    conversion_type: conversionType,
    referrer: fields.referrer || null
  }).catch(() => {});
}

async function persistPublicFormSubmission(formType, fields, sampleItems, options = {}) {
  const shouldNotify = options.notify !== false;
  const shouldSyncPipedrive = options.syncPipedrive !== false;
  await ensureDatabaseReady();
  const saved = await saveSubmission(formType, fields, sampleItems);
  const { id } = saved;

  // Re-fetch the full row so the notification email gets every populated
  // column. If the insert committed but the read fails during a DB wobble,
  // keep going with a synthetic row instead of failing the visitor.
  let submission = buildNotificationSubmission(formType, fields, sampleItems, id, null);
  try {
    const { rows } = await pool.query('SELECT * FROM form_submissions WHERE id = $1', [id]);
    submission = rows[0] || submission;
    if (sampleItems.length && !submission.stone_interest) {
      submission.stone_interest = sampleItems.map(s => s.name).filter(Boolean).join(', ');
    }
  } catch (err) {
    console.error('[form] post-save refetch error:', err.message);
  }

  if (shouldNotify && !saved.duplicate) notifySubmissionSafely(submission, formType);

  // Track I: also write into the matching typed table so the new per-form
  // views see the submission alongside the legacy archive. Best-effort -
  // a failure here mustn't block the public form response.
  let typed = null;
  if (!saved.duplicate) {
    try {
      if (typeof insertTypedSubmission === 'function') {
        typed = await insertTypedSubmission(pool, formType, fields, sampleItems);
      }
    } catch (err) {
      console.error('[form] typed insert error:', err.message);
    }
  }

  // Customer confirmation. Fires AFTER the typed insert because that is where
  // the WA-/SR- reference is minted — the warranty email exists mainly to give
  // the customer a durable copy of it. Fire-and-forget: notifyConfirmationSafely
  // swallows everything, so SendGrid being down can never fail a registration.
  if (!saved.duplicate) {
    notifyConfirmationSafely(formType, submission, sampleItems, typed && typed.reference, fields);
  }

  if (!saved.duplicate) trackOutreachConversion(formType, fields, id);

  // Pipedrive: forms -> HOT leads. Fire-and-forget so a Pipedrive 500 /
  // network blip never blocks the user.
  if (shouldSyncPipedrive && !saved.duplicate && process.env.PIPEDRIVE_API_TOKEN) {
    pipedrive.syncFormToPipedrive(formType, fields, sampleItems, typed)
      .catch(err => console.error('[pipedrive] sync error:', err.message));
  }

  return { id, reference: typed && typed.reference };
}

function queueFallbackSubmission(req, kind, formType, fields, sampleItems, err) {
  const queued = formFallbackQueue.enqueue({
    kind,
    formType,
    fields,
    sampleItems,
    meta: requestMeta(req, err)
  });
  const reference = fallbackReference(queued.id);
  return { queued, reference };
}

function queueFallbackFormResponse(req, res, formType, fields, sampleItems, err) {
  try {
    const { queued, reference } = queueFallbackSubmission(req, 'form', formType, fields, sampleItems, err);
    const submission = buildNotificationSubmission(formType, fields, sampleItems, queued.id, reference, 'queued');
    submission.message = [
      submission.message,
      `Fallback queue reference: ${reference}. Database save will replay automatically.`
    ].filter(Boolean).join('\n\n');
    notifySubmissionSafely(submission, `${formType} fallback`);
    console.warn(`[form-fallback] queued ${formType} as ${reference}:`, err.message);
    return res.status(202).json({ ok: true, queued: true, id: queued.id, reference });
  } catch (fallbackErr) {
    console.error('[form-fallback] queue failed:', fallbackErr.message);
    return res.status(500).json({ ok: false, error: 'Something went wrong. Please call us on 1300 257 420.' });
  }
}

// Warranty activation is the one public form with fields the visitor can't
// improvise — batch/lot come off the invoice or slab label, and the two dates
// have to be consistent with each other. Everything here mirrors the checks
// in public/warranty.html so a bypassed client can't write a half-populated
// activation. Scoped to 'Warranty Activation' only: every other form keeps
// the email-only check it has always had.
const WARRANTY_APPLICATIONS   = ['Kitchen benchtop', 'Bathroom benchtop', 'Laundry benchtop', 'Other'];
const WARRANTY_COVERAGE_TYPES = ['Residential', 'Commercial'];
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

function isRealIsoDate(v) {
  if (!ISO_DATE_RE.test(String(v || ''))) return false;
  const d = new Date(`${v}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === v;
}

function validateWarrantyFields(fields) {
  const text = k => String(fields[k] == null ? '' : fields[k]).trim();
  if (!text('stone_name') && !text('stone_interest')) return 'Please tell us the stone colour.';
  if (!text('batch_number')) return 'Batch number is required. It\u2019s on your invoice or the slab label.';
  if (!text('lot_number'))   return 'Shade is required. It\u2019s on your invoice or the underside of the slab.';
  if (!WARRANTY_APPLICATIONS.includes(text('application'))) {
    return 'Please select the application.';
  }
  if (!WARRANTY_COVERAGE_TYPES.includes(text('coverage_type'))) {
    return 'Please select the warranty type.';
  }
  if (!text('fabricator')) return 'Please tell us the fabricator or installer.';
  const purchase = text('purchase_date');
  const install  = text('installation_date');
  if (!isRealIsoDate(purchase)) return 'Please enter a valid purchase date.';
  if (!isRealIsoDate(install))  return 'Please enter a valid installation date.';
  // Both are real ISO dates here, so a plain string compare is a date compare.
  if (install < purchase) return 'Installation date can\u2019t be before the purchase date.';
  return null;
}

// The state list on /enquiry — the same eight the sample form offers. Kept
// here rather than trusting the select, because the client is not the
// boundary: anything can POST to /api/form-submit.
const AU_STATES = ['QLD', 'NSW', 'VIC', 'SA', 'WA', 'TAS', 'NT', 'ACT'];

function validateEnquiryFields(fields) {
  const text = k => String(fields[k] == null ? '' : fields[k]).trim();
  // Role drives the Pipedrive lead type, lead routing and the stonemason
  // question. It was optional on the form and unenforced here, so leads were
  // arriving with no type at all.
  if (!text('role')) return 'Please tell us which one you are.';
  if (!text('suburb')) return 'Suburb is required.';
  if (!AU_STATES.includes(text('state').toUpperCase())) return 'Please select your state.';
  // Every state above is Australian, so a postcode is exactly four digits.
  if (!/^\d{4}$/.test(text('postcode'))) return 'Please enter a 4-digit postcode.';
  if (!text('reason')) return 'Please select a reason for your enquiry.';
  if (!text('message')) return 'Please include a message.';
  return null;
}

async function handleForm(req, res, formType) {
  let fallbackFields = req.body || {};
  let fallbackSampleItems = [];
  try {
    const fields = { ...(req.body || {}) };
    fallbackFields = fields;
    if (!fields.email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(fields.email)) {
      return res.status(400).json({ ok: false, error: 'A valid email address is required.' });
    }
    if (formType === 'Enquiry') {
      const enquiryError = validateEnquiryFields(fields);
      if (enquiryError) return res.status(400).json({ ok: false, error: enquiryError });
      // Normalise before anything persists it, so 'qld' and 'QLD' are one
      // value in the database and one option in Pipedrive.
      fields.state = String(fields.state).trim().toUpperCase();
    }
    if (isCampaignEnquiry(formType, fields) && !/^\d{4}$/.test(String(fields.postcode || '').trim())) {
      // Postcode is required on the campaign enquiry form (Claire, 19 Oct).
      return res.status(400).json({ ok: false, error: 'Please enter your 4-digit postcode.' });
    }
    if (formType === 'Warranty Activation') {
      // `warranty_type` is accepted as an alias so an older cached copy of
      // warranty.html doesn't fail validation mid-deploy. coverage_type is
      // the canonical name — warranty_number is a different thing entirely.
      if (!fields.coverage_type && fields.warranty_type) fields.coverage_type = fields.warranty_type;
      const warrantyError = validateWarrantyFields(fields);
      if (warrantyError) return res.status(400).json({ ok: false, error: warrantyError });
    }
    const sampleItems = fields.sampleItems
      ? fields.sampleItems.slice(0, 3)
      : fields.samples
        ? (Array.isArray(fields.samples) ? fields.samples : [fields.samples])
            .slice(0, 3).map(slug => ({ slug, name: slug, collection: '' }))
        : [];
    fallbackSampleItems = sampleItems;
    if (formType === 'Sample Request' && sampleItems.length === 0 && !fields.stone_slug) {
      return res.status(400).json({ ok: false, error: 'Please select at least one sample.' });
    }
    if (fields.stone_slug && sampleItems.length === 0) {
      sampleItems.push({
        slug: fields.stone_slug,
        name: fields.stone_name || fields.stone_slug,
        collection: fields.stone_collection || ''
      });
      fallbackSampleItems = sampleItems;
    }
    const result = await persistPublicFormSubmission(formType, fields, sampleItems);
    if (formType === 'Sample Request' && typeof fields.meta_event_id === 'string') {
      sendMetaConversion(req, fields, 'Lead', fields.meta_event_id.slice(0, 64));
    }
    return res.json({ ok: true, id: result.id, reference: result.reference });
  } catch (err) {
    console.error(`[form] ${formType} error:`, err.message);
    return queueFallbackFormResponse(req, res, formType, fallbackFields, fallbackSampleItems, err);
  }
}

app.post('/api/order-sample', (req, res) => handleForm(req, res, 'Sample Request'));
app.post('/api/contact',      (req, res) => handleForm(req, res, 'Contact Enquiry'));

// ─── Warranty installation-photo upload (Track I) ───
// Used by /warranty.html before the warranty form is submitted. Photos go
// to Cloudinary; the public/secure URLs come back to the page, which then
// includes them in the warranty payload as `installation_photos`.
const warrantyUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024, files: 3 },
  fileFilter: (req, file, cb) => {
    const ok = ['image/jpeg', 'image/png', 'image/webp', 'image/heic', 'image/heif']
      .includes((file.mimetype || '').toLowerCase());
    cb(ok ? null : new Error('Only JPG, PNG, WebP, or HEIC images allowed.'), ok);
  }
});
app.post('/api/warranty-upload',
  (req, res, next) => warrantyUpload.array('photos', 3)(req, res, (err) => {
    if (err) return res.status(400).json({ ok: false, error: err.message });
    next();
  }),
  async (req, res) => {
    try {
      if (!req.files || !req.files.length) {
        return res.status(400).json({ ok: false, error: 'No photos uploaded.' });
      }
      const urls = [];
      for (const file of req.files) {
        const result = await new Promise((resolve, reject) => {
          const stream = cloudinary.uploader.upload_stream(
            {
              folder: 'alpha-surfaces/warranty-photos',
              resource_type: 'image',
              use_filename: true,
              unique_filename: true
            },
            (err, r) => err ? reject(err) : resolve(r)
          );
          stream.end(file.buffer);
        });
        urls.push(result.secure_url);
      }
      res.json({ ok: true, urls });
    } catch (err) {
      console.error('[warranty-upload]', err.message);
      res.status(500).json({ ok: false, error: 'Upload failed.' });
    }
  }
);

// Generic submit endpoint for new public forms (enquiry, warranty, …).
// Maps `form_type` in the body to the human-readable label stored in
// form_submissions.form_type, then delegates to the same handler that
// covers Sample Request / Contact Enquiry — so DB insert, raw_data
// JSONB capture, and SMS+email notifications all flow the same way.
const FORM_TYPE_LABELS = {
  enquiry:  'Enquiry',
  warranty: 'Warranty Activation',
};
app.post('/api/form-submit', (req, res) => {
  const raw = String(req.body && req.body.form_type || '').toLowerCase().trim();
  // Showroom check-in lives outside the form_submissions pipeline because
  // walk-ins often won't share an email — handleForm requires one. We write
  // straight into showroom_checkins via insertTypedSubmission and fire the
  // standard SMS+email notification with a synthetic submission object so
  // Belinda's alerts still go out.
  if (raw === 'showroom-checkin') {
    return handleShowroomCheckin(req, res);
  }
  const label = FORM_TYPE_LABELS[raw];
  if (!label) {
    return res.status(400).json({ ok: false, error: 'Unknown form type.' });
  }
  return handleForm(req, res, label);
});

async function persistShowroomCheckin(fields, options = {}) {
  const shouldNotify = options.notify !== false;
  const shouldSyncPipedrive = options.syncPipedrive !== false;
  await ensureDatabaseReady();
  const typed = await insertTypedSubmission(pool, 'Showroom Check-In', fields);
  if (!typed) throw new Error('Could not save check-in.');

  const submission = buildNotificationSubmission(
    'Showroom Check-In',
    fields,
    [],
    typed.id,
    typed.reference
  );

  if (shouldNotify) notifySubmissionSafely(submission, 'Showroom Check-In');

  // Pipedrive: log walk-in as a completed activity on the person record.
  if (shouldSyncPipedrive && process.env.PIPEDRIVE_API_TOKEN) {
    pipedrive.syncFormToPipedrive('Showroom Check-In', fields, [], typed)
      .catch(err => console.error('[pipedrive] showroom sync error:', err.message));
  }

  return typed;
}

async function handleShowroomCheckin(req, res) {
  let fields = null;
  try {
    const f = req.body || {};
    const name  = String(f.name  || '').trim();
    const phone = String(f.phone || '').trim();
    if (!name)  return res.status(400).json({ ok: false, error: 'Name is required.' });
    if (!phone) return res.status(400).json({ ok: false, error: 'Phone is required.' });
    const role = String(f.i_am_a || f.role || '').trim();
    // Required (Belinda/Sean, 8 Oct 2026): 80 walk-ins from September have no visitor type,
    // so the reports can't say who came in. The iPad page already requires it; this stops
    // any other caller (an old cached page, a script) saving one without it.
    if (!role) return res.status(400).json({ ok: false, error: 'Please select one option for "I am a".' });
    if (!String(f.state || '').trim()) return res.status(400).json({ ok: false, error: 'Please select the state they live in.' });
    fields = {
      _client_submission_id: f._client_submission_id || f.client_submission_id || f.submission_uuid || null,
      name,
      phone,
      email: f.email ? String(f.email).trim() : null,
      role: role || null,
      i_am_a: role || null,
      // `interested_in` is the product category the visitor came in for
      // (Engineered Stone / Porcelain Tiles) — it maps straight onto the
      // Pipedrive Product Category field. Distinct from `i_am_a`, which is
      // who they are; the two used to be conflated in one column.
      interested_in: f.interested_in ? String(f.interested_in).trim() : null,
      state: f.state ? String(f.state).trim().toUpperCase() : null,
      stone_interest: f.interested_in ? String(f.interested_in).trim() : (f.stone_interest || null),
      source: f.source || null,
      message: f.message || f.notes || null,
      consent: !!f.consent
    };
    const typed = await persistShowroomCheckin(fields);

    return res.json({ ok: true, id: typed.id, reference: typed.reference });
  } catch (err) {
    console.error('[form] Showroom Check-In error:', err.message);
    return queueFallbackFormResponse(req, res, 'Showroom Check-In', fields || req.body || {}, [], err);
  }
}

function generateUnsubscribeUrl(email) {
  const secret  = process.env.SESSION_SECRET || 'alpha-surfaces-secret';
  const token   = crypto.createHmac('sha256', secret).update(email.toLowerCase().trim()).digest('hex').substring(0, 16);
  const base    = process.env.SITE_URL || 'https://alphasurfaces.com.au';
  return `${base}/unsubscribe?email=${encodeURIComponent(email)}&token=${token}`;
}

app.post('/api/subscribe', async (req, res) => {
  let fallbackEmail = null;
  let fallbackMeta = null;
  try {
    const { email, consent } = req.body;
    fallbackEmail = email;
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ ok: false, error: 'A valid email address is required.' });
    }
    if (!consent) {
      return res.status(400).json({ ok: false, error: 'Please tick the consent checkbox to subscribe.' });
    }
    const meta = {
      ip:        req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.ip,
      userAgent: req.headers['user-agent'] || '',
      sourceUrl: req.headers['referer']    || ''
    };
    fallbackMeta = meta;
    await ensureDatabaseReady();
    const row = await saveSubscriber(email, meta);
    notifySubscribe(email, row.id, row.consent_timestamp_utc).catch(err =>
      console.error('[notify] Subscribe error:', err.message)
    );
    return res.json({ ok: true });
  } catch (err) {
    if (err.message === 'SUPPRESSED') return res.json({ ok: true });
    console.error('[form] Subscribe error:', err.message);
    try {
      const fields = {
        _client_submission_id: req.body && (req.body._client_submission_id || req.body.client_submission_id || req.body.submission_uuid),
        email: fallbackEmail || (req.body && req.body.email) || '',
        consent: true,
        source: fallbackMeta?.sourceUrl || req.headers.referer || null
      };
      const { queued, reference } = queueFallbackSubmission(req, 'subscribe', 'Newsletter', fields, [], err);
      const submission = buildNotificationSubmission('Newsletter', fields, [], queued.id, reference, 'queued');
      submission.message = `Fallback queue reference: ${reference}. Subscriber will be saved when the database is available.`;
      notifySubmissionSafely(submission, 'Newsletter fallback');
      console.warn(`[form-fallback] queued Newsletter as ${reference}:`, err.message);
      return res.status(202).json({ ok: true, queued: true, id: queued.id, reference });
    } catch (fallbackErr) {
      console.error('[form-fallback] subscribe queue failed:', fallbackErr.message);
      return res.status(500).json({ ok: false, error: 'Something went wrong. Please call us on 1300 257 420.' });
    }
  }
});

app.get('/unsubscribe', async (req, res) => {
  const { email, token } = req.query;
  if (!email) return res.status(400).send(unsubscribePage('Invalid unsubscribe link.', false));
  const secret   = process.env.SESSION_SECRET || 'alpha-surfaces-secret';
  const expected = crypto.createHmac('sha256', secret).update(email.toLowerCase().trim()).digest('hex').substring(0, 16);
  if (token !== expected) return res.status(400).send(unsubscribePage('This unsubscribe link is invalid or has expired.', false));
  try {
    await unsubscribeEmail(email, 'email-link');
    return res.send(unsubscribePage('You\'ve been unsubscribed.', true, email));
  } catch (err) {
    console.error('[unsubscribe] Error:', err.message);
    return res.status(500).send(unsubscribePage('Something went wrong. Please try again.', false));
  }
});

function unsubscribePage(message, success, email = '') {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Unsubscribe — Alpha Surfaces</title>
<style>
  body { font-family:Georgia,sans-serif; background:#f3f1e6; display:flex;
         align-items:center; justify-content:center; min-height:100vh;
         margin:0; padding:24px; box-sizing:border-box; }
  .card { background:#fff; border-radius:12px; padding:48px 40px;
          max-width:480px; width:100%; text-align:center; }
  .icon { font-size:40px; margin-bottom:16px; }
  h1 { font-size:22px; color:#564D22; margin:0 0 12px; }
  p  { color:#666; font-size:15px; line-height:1.6; margin:0 0 24px; }
  a  { color:#564D22; }
</style></head>
<body><div class="card">
  <div class="icon">${success ? '✓' : '✕'}</div>
  <h1>${success ? 'Unsubscribed' : 'Something went wrong'}</h1>
  <p>${message}${success && email ? `<br><br>We've removed <strong>${email}</strong> from our mailing list.` : ''}</p>
  <p><a href="/">Return to Alpha Surfaces</a></p>
  <p style="font-size:12px;color:#999;margin-top:32px">
    Alpha Surfaces Pty Ltd · ABN 21 677 729 350<br>
    13 Enterprise Street, Kunda Park QLD 4556
  </p>
</div></body></html>`;
}

// ─── Auth Routes ───
// To generate a hash for a new password, run:
// node -e "const b = require('bcryptjs'); b.hash('yourpassword', 12).then(h => console.log(h))"
// Then set ADMIN_PASSWORD in Railway to the hash string
app.post('/api/login', loginLimiter, async (req, res) => {
  const { password } = req.body;
  const storedPassword = ADMIN_PASSWORD;

  let valid = await bcrypt.compare(password, storedPassword);
  if (!valid && !storedPassword.startsWith('$2')) {
    valid = password === storedPassword;
  }

  if (valid) {
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, { created: Date.now() });
    res.cookie('alpha_session', token, { httpOnly: true, sameSite: 'strict', secure: process.env.NODE_ENV === 'production', maxAge: 86400000 });
    return res.json({ ok: true });
  }
  res.status(401).json({ error: 'Wrong password' });
});

app.post('/api/logout', (req, res) => {
  const token = req.cookies?.alpha_session;
  if (token) sessions.delete(token);
  res.clearCookie('alpha_session');
  res.json({ ok: true });
});

app.get('/api/auth-check', (req, res) => {
  const token = req.cookies?.alpha_session;
  if (token && sessions.has(token)) return res.json({ authenticated: true });
  // Super_admins authenticated via the projects portal also count as CMS auth.
  const pUser = resolveProjectsUser(req);
  if (pUser && pUser.role === 'super_admin' && !pUser.must_change_password) {
    return res.json({ authenticated: true, source: 'projects' });
  }
  res.json({ authenticated: false });
});

// ─── Projects ticket tracker (self-contained module) ───
const projectsModule = require('./projects-routes')(app, { pool, sessions, loginLimiter });
if (projectsModule && typeof projectsModule.resolveUser === 'function') {
  resolveProjectsUser = projectsModule.resolveUser;
}

cmsCore.mountCms(app, { pool, authMiddleware, dataDir: DATA_DIR });

// ─── Content API (public read, auth write) ───
app.get('/api/content', (req, res) => {
  res.json(loadContent());
});

app.put('/api/content', authMiddleware, (req, res) => {
  try {
    // Auto-snapshot current content before writing
    const current = loadContent();
    versions.createVersion('content', current, {
      source: 'cms-save',
      autoLabel: 'Manual save',
      changeCount: 0,
    });
    saveContent(req.body);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: 'Failed to save' });
  }
});

// Partial update - merge specific section
app.patch('/api/content/:section', authMiddleware, (req, res) => {
  try {
    const content = loadContent();
    content[req.params.section] = req.body;
    saveContent(content);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: 'Failed to save' });
  }
});

// ─── File type validation (magic bytes) ───
function validateImageType(buffer) {
  if (buffer.length < 12) return false;

  // JPEG: FF D8 FF
  if (buffer[0] === 0xFF && buffer[1] === 0xD8 && buffer[2] === 0xFF) return true;

  // PNG: 89 50 4E 47
  if (buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4E && buffer[3] === 0x47) return true;

  // WebP: bytes 8-11 are "WEBP" (57 45 42 50)
  if (buffer[8] === 0x57 && buffer[9] === 0x45 && buffer[10] === 0x42 && buffer[11] === 0x50) return true;

  // GIF87a: 47 49 46 38 37 61
  // GIF89a: 47 49 46 38 39 61
  if (
    buffer[0] === 0x47 && buffer[1] === 0x49 && buffer[2] === 0x46 &&
    buffer[3] === 0x38 && (buffer[4] === 0x37 || buffer[4] === 0x39) && buffer[5] === 0x61
  ) return true;

  return false;
}

// ─── Railway environment variables API ───
const RAILWAY_API_URL = 'https://backboard.railway.app/graphql/v2';
const RAILWAY_PROJECT_ID = '83e36e08-4562-42ac-a39c-8111a7ceb192';
const RAILWAY_SERVICE_ID = '64c256bc-0b41-4485-9611-8624dab25425';

// Railway has two token formats:
// - Project tokens (UUID format) — auth via `Project-Access-Token` header, scoped to one environment
// - Personal account tokens (longer opaque string) — auth via `Authorization: Bearer`, account-wide
// Detect by UUID shape and route to the correct header.
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function railwayAuthHeaders(token) {
  return UUID_RE.test(token)
    ? { 'Content-Type': 'application/json', 'Project-Access-Token': token }
    : { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` };
}

app.post('/api/admin/railway-vars', authMiddleware, async (req, res) => {
  const { vars } = req.body;
  if (!vars || typeof vars !== 'object') {
    return res.status(400).json({ ok: false, error: 'Invalid payload' });
  }

  // Railway sets NODE_ENV=production on BOTH envs. The reliable indicator is
  // RAILWAY_ENVIRONMENT_NAME ("staging" | "production"), set by the platform.
  const isProduction = (process.env.RAILWAY_ENVIRONMENT_NAME || '').toLowerCase() === 'production';
  const token = isProduction
    ? process.env.RAILWAY_TOKEN_PRODUCTION
    : process.env.RAILWAY_TOKEN_STAGING;

  if (!token) {
    return res.status(500).json({ ok: false, error: 'Railway token not configured' });
  }

  const headers = railwayAuthHeaders(token);

  try {
    const envRes = await fetch(RAILWAY_API_URL, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        query: `query { project(id: "${RAILWAY_PROJECT_ID}") {
          environments { edges { node { id name } } }
        }}`
      })
    });
    const envData = await envRes.json();
    if (envData.errors) {
      console.error('[railway-vars] GraphQL error:', JSON.stringify(envData.errors));
      return res.status(500).json({ ok: false, error: envData.errors[0]?.message || 'Railway API error' });
    }
    const envName = isProduction ? 'production' : 'staging';
    const envs = envData.data.project.environments.edges.map(e => e.node);
    const env = envs.find(e => e.name.toLowerCase() === envName) || envs[0];

    for (const [name, value] of Object.entries(vars)) {
      await fetch(RAILWAY_API_URL, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          query: `mutation UpsertVariable($input: VariableUpsertInput!) {
            variableUpsert(input: $input)
          }`,
          variables: {
            input: {
              projectId: RAILWAY_PROJECT_ID,
              serviceId: RAILWAY_SERVICE_ID,
              environmentId: env.id,
              name,
              value
            }
          }
        })
      });
    }

    res.json({ ok: true });
  } catch (err) {
    console.error('[railway-vars] Error:', err.message);
    res.status(500).json({ ok: false, error: err.message });
  }
});

// ─── Forms CMS + Submissions Dashboard ───
const FORMS_PATH = path.join(DATA_DIR, 'forms.json');
// Seed forms.json on first boot — and self-heal if a prior deploy wrote an
// empty stub. The bundled defaults live at seeds/forms.json (NOT under data/)
// because Railway mounts a persistent volume on top of /app/data, which would
// shadow anything baked into the image at data/forms.json. Reading the seed
// from outside the volume mount is what makes this actually work.
// Admin edits via PUT are preserved (forms.length > 0 → skip).
{
  const FORMS_SEED = path.join(__dirname, 'seeds', 'forms.json');
  if (fs.existsSync(FORMS_SEED)) {
    let needsSeed = !fs.existsSync(FORMS_PATH);
    if (!needsSeed) {
      try {
        const cur = JSON.parse(fs.readFileSync(FORMS_PATH, 'utf8'));
        needsSeed = !cur || !Array.isArray(cur.forms) || cur.forms.length === 0;
      } catch { needsSeed = true; }
    }
    if (needsSeed) {
      try {
        fs.mkdirSync(path.dirname(FORMS_PATH), { recursive: true });
        fs.copyFileSync(FORMS_SEED, FORMS_PATH);
        console.log('[forms] Seeded', FORMS_PATH, 'from', FORMS_SEED);
      } catch (e) {
        console.error('[forms] Seed failed:', e.message);
      }
    } else {
      console.log('[forms] Skip seed — existing file has', FORMS_PATH);
    }
  } else {
    console.error('[forms] Seed source missing:', FORMS_SEED);
  }
}

// ─── Notifications settings (multi-recipient per-form, instant/daily cadence) ───
const NOTIFICATIONS_PATH = path.join(DATA_DIR, 'notifications.json');
// Same volume-shadow gotcha applies — bundled defaults must live in seeds/.
{
  const NOTIF_SEED = path.join(__dirname, 'seeds', 'notifications.json');
  if (fs.existsSync(NOTIF_SEED)) {
    let needsSeed = !fs.existsSync(NOTIFICATIONS_PATH);
    if (!needsSeed) {
      try {
        const cur = JSON.parse(fs.readFileSync(NOTIFICATIONS_PATH, 'utf8'));
        // Treat as needing seed only if structure is missing entirely; preserve admin edits.
        needsSeed = !cur || !cur.notifications || typeof cur.notifications !== 'object';
      } catch { needsSeed = true; }
    }
    if (needsSeed) {
      try {
        fs.mkdirSync(path.dirname(NOTIFICATIONS_PATH), { recursive: true });
        fs.copyFileSync(NOTIF_SEED, NOTIFICATIONS_PATH);
        console.log('[notify] Seeded', NOTIFICATIONS_PATH, 'from', NOTIF_SEED);
      } catch (e) {
        console.error('[notify] Seed failed:', e.message);
      }
    } else {
      console.log('[notify] Skip seed — existing file has', NOTIFICATIONS_PATH);
    }
  } else {
    console.error('[notify] Seed source missing:', NOTIF_SEED);
  }
}
notifications.setSettingsPath(NOTIFICATIONS_PATH);

// ─── Notifications admin API ───
app.get('/api/admin/notifications', authMiddleware, (req, res) => {
  try {
    const cfg = readNotifSettings();
    res.json(cfg || { notifications: {}, _state: {} });
  } catch (err) { res.status(500).json({ ok: false, error: err.message }); }
});

// Show the admin which notification env vars are configured (presence only — no values).
app.get('/api/admin/notifications/_status', authMiddleware, (req, res) => {
  try {
    res.json({
      ok: true,
      twilio: !!(process.env.TWILIO_ACCOUNT_SID && process.env.TWILIO_AUTH_TOKEN),
      smtp: !!(process.env.SMTP_USER && process.env.SMTP_PASS),
      fromNumber: process.env.TWILIO_FROM || null,
      smtpFrom: process.env.SMTP_USER || null,
      railwayToken: !!((process.env.RAILWAY_ENVIRONMENT_NAME || '').toLowerCase() === 'production'
        ? process.env.RAILWAY_TOKEN_PRODUCTION
        : process.env.RAILWAY_TOKEN_STAGING)
    });
  } catch (err) { res.status(500).json({ ok: false, error: err.message }); }
});

app.put('/api/admin/notifications/:formId', authMiddleware, (req, res) => {
  try {
    const cfg = readNotifSettings() || { notifications: {}, _state: {} };
    const formId = req.params.formId;
    if (!cfg.notifications[formId]) {
      return res.status(404).json({ ok: false, error: 'Unknown form ID: ' + formId });
    }
    // Accept partial update — replace the form's block, keep label.
    const incoming = req.body || {};
    const existing = cfg.notifications[formId];
    cfg.notifications[formId] = {
      label: existing.label,
      sms: {
        enabled: !!(incoming.sms && incoming.sms.enabled),
        recipients: Array.isArray(incoming.sms && incoming.sms.recipients) ? incoming.sms.recipients : []
      },
      email: {
        enabled: !!(incoming.email && incoming.email.enabled),
        recipients: Array.isArray(incoming.email && incoming.email.recipients) ? incoming.email.recipients : []
      }
    };
    writeNotifSettings(cfg);
    res.json({ ok: true, notification: cfg.notifications[formId] });
  } catch (err) { res.status(500).json({ ok: false, error: err.message }); }
});

app.post('/api/admin/notifications/:formId/test', authMiddleware, async (req, res) => {
  try {
    // Optional ?channel=sms|email to test only one channel.
    const channel = req.query.channel || (req.body && req.body.channel) || null;
    if (channel && channel !== 'sms' && channel !== 'email') {
      return res.status(400).json({ ok: false, error: 'channel must be sms, email, or omitted' });
    }
    const results = await sendTestForForm(req.params.formId, channel);
    res.json({ ok: true, channel: channel || 'both', results });
  } catch (err) { res.status(500).json({ ok: false, error: err.message }); }
});

// Manual digest fire (admin button + smoke test). Returns send summary.
app.post('/api/admin/notifications/_digest-now', authMiddleware, async (req, res) => {
  try {
    const result = await sendDailyDigest({ pool });
    res.json(result);
  } catch (err) { res.status(500).json({ ok: false, error: err.message }); }
});

app.get('/api/admin/forms', authMiddleware, (req, res) => {
  try {
    const raw  = fs.existsSync(FORMS_PATH) ? fs.readFileSync(FORMS_PATH, 'utf8') : '{"forms":[]}';
    res.json(JSON.parse(raw));
  } catch (err) { res.status(500).json({ ok: false, error: err.message }); }
});

app.put('/api/admin/forms/:formId', authMiddleware, (req, res) => {
  try {
    const raw   = fs.existsSync(FORMS_PATH) ? fs.readFileSync(FORMS_PATH, 'utf8') : '{"forms":[]}';
    const data  = JSON.parse(raw);
    const index = data.forms.findIndex(f => f.id === req.params.formId);
    if (index === -1) return res.status(404).json({ ok: false, error: 'Form not found' });
    data.forms[index] = { ...data.forms[index], ...req.body };
    fs.writeFileSync(FORMS_PATH, JSON.stringify(data, null, 2));
    res.json({ ok: true, form: data.forms[index] });
  } catch (err) { res.status(500).json({ ok: false, error: err.message }); }
});

// ─── Submissions dashboard ───
// Helper: build WHERE clause from query filters.
// Supports:
//   form_type      — exact match on form_submissions.form_type
//   category       — semantic category mapped to form_type + store_location:
//                    'sample'  → form_type='Sample Request'
//                    'contact' → form_type='Contact Enquiry' AND store_location IS NULL
//                    'partner' → form_type='Contact Enquiry' AND store_location IS NOT NULL
//   status         — exact match on status (e.g. 'new', 'actioned')
//   q              — case-insensitive ILIKE across name/email/phone/message
//   date_from/date_to — ISO date strings; inclusive on the day
function buildSubmissionsWhere(q) {
  const vals = [];
  const where = [];
  if (q.form_type)  { vals.push(q.form_type); where.push(`form_type = $${vals.length}`); }
  if (q.category === 'sample') {
    where.push(`form_type = 'Sample Request'`);
  } else if (q.category === 'contact') {
    where.push(`form_type = 'Contact Enquiry' AND (store_location IS NULL OR store_location = '')`);
  } else if (q.category === 'partner') {
    where.push(`form_type = 'Contact Enquiry' AND store_location IS NOT NULL AND store_location <> ''`);
  }
  if (q.status) { vals.push(q.status); where.push(`status = $${vals.length}`); }
  if (q.q) {
    vals.push('%' + q.q + '%');
    const i = vals.length;
    where.push(`(name ILIKE $${i} OR email ILIKE $${i} OR phone ILIKE $${i} OR message ILIKE $${i} OR company ILIKE $${i})`);
  }
  if (q.date_from) { vals.push(q.date_from); where.push(`submitted_at >= $${vals.length}::date`); }
  if (q.date_to)   { vals.push(q.date_to);   where.push(`submitted_at < ($${vals.length}::date + INTERVAL '1 day')`); }
  return { vals, where: where.length ? ' WHERE ' + where.join(' AND ') : '' };
}

app.get('/api/admin/submissions', authMiddleware, async (req, res) => {
  try {
    const { limit = 50, offset = 0 } = req.query;
    const { vals, where } = buildSubmissionsWhere(req.query);

    // Aggregate sample item names so the table can show stones at a glance
    // without n+1 queries. STRING_AGG keeps order by the items' insert id.
    const dataQ = `
      SELECT s.*,
             COALESCE(
               (SELECT STRING_AGG(stone_name, ', ' ORDER BY id)
                  FROM sample_request_items
                 WHERE submission_id = s.id),
               ''
             ) AS samples,
             (SELECT COUNT(*)::int FROM sample_request_items WHERE submission_id = s.id) AS sample_count
        FROM form_submissions s
        ${where}
       ORDER BY submitted_at DESC
       LIMIT $${vals.length+1} OFFSET $${vals.length+2}
    `;
    const dataVals = [...vals, parseInt(limit), parseInt(offset)];
    const { rows } = await pool.query(dataQ, dataVals);

    const { rows: cr } = await pool.query(
      `SELECT COUNT(*) FROM form_submissions${where}`, vals
    );

    // Headline counts by category — useful for nav badges.
    const { rows: counts } = await pool.query(`
      SELECT
        COUNT(*) FILTER (WHERE status='new')                                                         AS new_total,
        COUNT(*) FILTER (WHERE form_type='Sample Request' AND status='new')                          AS new_sample,
        COUNT(*) FILTER (WHERE form_type='Contact Enquiry' AND (store_location IS NULL OR store_location='') AND status='new') AS new_contact,
        COUNT(*) FILTER (WHERE form_type='Contact Enquiry' AND store_location IS NOT NULL AND store_location<>'' AND status='new') AS new_partner
      FROM form_submissions
    `);

    res.json({
      ok: true,
      submissions: rows,
      total: parseInt(cr[0].count),
      counts: counts[0]
    });
  } catch (err) {
    console.error('[admin/submissions] error:', err.message);
    res.status(500).json({ ok: false, error: err.message });
  }
});

// CSV export — must be declared BEFORE /:id so Express doesn't match
// "export" as the :id param (which then fails as a Postgres integer cast).
// Supports an `ids` query param (comma-separated) for selective download
// from the admin UI checkboxes; falls back to all rows otherwise.
app.get('/api/admin/submissions/export', authMiddleware, async (req, res) => {
  try {
    const { form_type, ids } = req.query;
    const vals = [];
    const conditions = [];

    if (ids) {
      const idList = ids.split(',').map(Number).filter(n => !isNaN(n) && n > 0);
      if (idList.length === 0) {
        return res.status(400).json({ ok: false, error: 'No valid IDs provided' });
      }
      conditions.push(`id = ANY($${vals.length + 1}::int[])`);
      vals.push(idList);
    }

    if (form_type) {
      conditions.push(`form_type = $${vals.length + 1}`);
      vals.push(form_type);
    }

    let query = 'SELECT * FROM form_submissions';
    if (conditions.length > 0) query += ' WHERE ' + conditions.join(' AND ');
    query += ' ORDER BY submitted_at DESC';

    const { rows } = await pool.query(query, vals);

    // Pull sample items for any Sample Request rows in the result set
    const sampleRows = rows.filter(r => r.form_type === 'Sample Request');
    const sampleMap = {};
    if (sampleRows.length) {
      const ids = sampleRows.map(r => r.id);
      const sr = await pool.query(
        `SELECT submission_id, stone_name FROM sample_request_items
          WHERE submission_id = ANY($1::int[]) ORDER BY id`, [ids]
      );
      sr.rows.forEach(it => {
        (sampleMap[it.submission_id] ||= []).push(it.stone_name);
      });
    }

    const cols = ['id','form_type','submitted_at','name','email','phone',
                  'company','role','reason',
                  'unit','street','suburb','postcode','state','store_location',
                  'stone_interest','message','source','consent','status'];

    // Discover any keys in raw_data that don't have a dedicated column,
    // so newly-added form fields surface in the CSV before a column exists.
    const skip = new Set(['name','first_name','last_name','email','phone','company',
                          'stone_interest','message','special_instructions','postcode',
                          'state','store_location','source','consent','status',
                          'i_am_a','role','type','reason','enquiry_reason',
                          'street','suburb','unit',
                          'sampleItems','samples']);
    const extraKeys = new Set();
    rows.forEach(r => {
      if (r.raw_data && typeof r.raw_data === 'object') {
        Object.keys(r.raw_data).forEach(k => {
          if (!cols.includes(k) && !skip.has(k)) extraKeys.add(k);
        });
      }
    });
    const extraCols = [...extraKeys].sort();
    const allCols = [...cols, ...extraCols, 'sample_items'];

    const escapeCSV = (v) => {
      if (v == null) return '';
      const s = v instanceof Date ? v.toISOString() : String(v);
      return (s.includes(',') || s.includes('"') || s.includes('\n'))
        ? `"${s.replace(/"/g,'""')}"` : s;
    };

    const csv = [
      allCols.join(','),
      ...rows.map(r => {
        const base = cols.map(c => escapeCSV(r[c]));
        const extra = extraCols.map(k => escapeCSV(r.raw_data?.[k]));
        const rawSamples = r.raw_data?.sampleItems || r.raw_data?.samples || [];
        const dbSamples = sampleMap[r.id] || [];
        const sampleStr = dbSamples.length
          ? dbSamples.join('; ')
          : Array.isArray(rawSamples)
            ? rawSamples.map(s => typeof s === 'object' ? (s.name || s.slug || JSON.stringify(s)) : s).join('; ')
            : '';
        return [...base, ...extra, escapeCSV(sampleStr)].join(',');
      })
    ].join('\n');

    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', `attachment; filename="submissions-${Date.now()}.csv"`);
    res.send(csv);
  } catch (err) {
    console.error('[admin/submissions/export] error:', err.message);
    res.status(500).json({ ok: false, error: err.message });
  }
});

// Single submission with its sample items, for the detail drawer.
app.get('/api/admin/submissions/:id', authMiddleware, async (req, res) => {
  try {
    const { rows } = await pool.query(
      'SELECT * FROM form_submissions WHERE id = $1', [req.params.id]
    );
    if (!rows.length) return res.status(404).json({ ok: false, error: 'Not found' });
    const submission = rows[0];

    let items = [];
    if (submission.form_type === 'Sample Request') {
      const r = await pool.query(
        'SELECT id, stone_slug, stone_name, collection FROM sample_request_items WHERE submission_id = $1 ORDER BY id',
        [submission.id]
      );
      items = r.rows;
    }

    res.json({ ok: true, submission, sampleItems: items });
  } catch (err) {
    console.error('[admin/submissions/:id] error:', err.message);
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.patch('/api/admin/submissions/:id', authMiddleware, async (req, res) => {
  try {
    const allowed = ['new', 'actioned', 'archived'];
    const status = req.body.status;
    if (!allowed.includes(status)) {
      return res.status(400).json({ ok: false, error: `status must be one of ${allowed.join(', ')}` });
    }
    await pool.query('UPDATE form_submissions SET status = $1 WHERE id = $2',
      [status, req.params.id]);
    res.json({ ok: true });
  } catch (err) { res.status(500).json({ ok: false, error: err.message }); }
});

// ─── Newsletter subscribers (separate table) ───
function buildNewsletterWhere(q) {
  const vals = [];
  const where = [];
  if (q.status) { vals.push(q.status); where.push(`status = $${vals.length}`); }
  if (q.q) {
    vals.push('%' + q.q + '%');
    where.push(`email ILIKE $${vals.length}`);
  }
  if (q.date_from) { vals.push(q.date_from); where.push(`consent_timestamp_utc >= $${vals.length}::date`); }
  if (q.date_to)   { vals.push(q.date_to);   where.push(`consent_timestamp_utc < ($${vals.length}::date + INTERVAL '1 day')`); }
  return { vals, where: where.length ? ' WHERE ' + where.join(' AND ') : '' };
}

app.get('/api/admin/newsletter', authMiddleware, async (req, res) => {
  try {
    const { limit = 50, offset = 0 } = req.query;
    const { vals, where } = buildNewsletterWhere(req.query);

    const dataQ = `
      SELECT id, email, consent_timestamp_utc, confirmed_timestamp_utc,
             ip_address, user_agent, source_url, status,
             unsubscribed_timestamp_utc, unsubscribe_method
        FROM newsletter_subscribers
        ${where}
       ORDER BY consent_timestamp_utc DESC
       LIMIT $${vals.length+1} OFFSET $${vals.length+2}
    `;
    const dataVals = [...vals, parseInt(limit), parseInt(offset)];
    const { rows } = await pool.query(dataQ, dataVals);

    const { rows: cr } = await pool.query(
      `SELECT COUNT(*) FROM newsletter_subscribers${where}`, vals
    );

    const { rows: counts } = await pool.query(`
      SELECT
        COUNT(*) FILTER (WHERE status='active')        AS active,
        COUNT(*) FILTER (WHERE status='unsubscribed')  AS unsubscribed,
        COUNT(*) FILTER (WHERE status='pending')       AS pending,
        COUNT(*)                                       AS total_all
      FROM newsletter_subscribers
    `);

    res.json({
      ok: true,
      subscribers: rows,
      total: parseInt(cr[0].count),
      counts: counts[0]
    });
  } catch (err) {
    console.error('[admin/newsletter] error:', err.message);
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.get('/api/admin/newsletter/export', authMiddleware, async (req, res) => {
  try {
    const { vals, where } = buildNewsletterWhere(req.query);
    const { rows } = await pool.query(`
      SELECT id, email, consent_timestamp_utc, confirmed_timestamp_utc,
             ip_address, user_agent, source_url, status,
             unsubscribed_timestamp_utc, unsubscribe_method
        FROM newsletter_subscribers
        ${where}
       ORDER BY consent_timestamp_utc DESC
    `, vals);
    const cols = ['id','email','consent_timestamp_utc','confirmed_timestamp_utc',
                  'ip_address','source_url','status',
                  'unsubscribed_timestamp_utc','unsubscribe_method'];
    const escape = v => {
      if (v == null) return '';
      const s = v instanceof Date ? v.toISOString() : String(v);
      return s.includes(',') || s.includes('"') || s.includes('\n')
        ? `"${s.replace(/"/g,'""')}"` : s;
    };
    const csv = [
      cols.join(','),
      ...rows.map(r => cols.map(c => escape(r[c])).join(','))
    ].join('\n');
    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', `attachment; filename="newsletter-${Date.now()}.csv"`);
    res.send(csv);
  } catch (err) {
    console.error('[admin/newsletter/export] error:', err.message);
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.patch('/api/admin/newsletter/:id', authMiddleware, async (req, res) => {
  try {
    const allowed = ['active', 'unsubscribed', 'pending'];
    const status = req.body.status;
    if (!allowed.includes(status)) {
      return res.status(400).json({ ok: false, error: `status must be one of ${allowed.join(', ')}` });
    }
    if (status === 'unsubscribed') {
      await pool.query(
        `UPDATE newsletter_subscribers
            SET status='unsubscribed',
                unsubscribed_timestamp_utc=NOW(),
                unsubscribe_method='admin'
          WHERE id=$1`, [req.params.id]
      );
    } else {
      await pool.query(
        'UPDATE newsletter_subscribers SET status=$1 WHERE id=$2',
        [status, req.params.id]
      );
    }
    res.json({ ok: true });
  } catch (err) { res.status(500).json({ ok: false, error: err.message }); }
});

// ─── Upload route ───
app.post('/api/upload', authMiddleware, upload.single('image'), (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: 'No file provided.' });
  }

  if (!validateImageType(req.file.buffer)) {
    return res.status(400).json({ error: 'Invalid file type. Only JPEG, PNG, WebP and GIF images are allowed.' });
  }

  const b64 = req.file.buffer.toString('base64');
  const dataUri = `data:${req.file.mimetype};base64,${b64}`;

  cloudinary.uploader.upload(dataUri, { folder: 'alpha-surfaces' }, (err, result) => {
    if (err) {
      return res.status(500).json({ error: 'Upload failed.' });
    }
    res.json({ url: result.secure_url });
  });
});

// ─── AI CMS Routes ───

const aiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 20,
  message: { error: 'Too many AI requests. Please slow down.' },
});

// Video generation jobs (in-memory)
const videoJobs = new Map();

// Build the system prompt used by all LLM providers
function buildSystemPrompt(currentContent) {
  return `You are the AI content editor for Alpha Surfaces, a premium Australian benchtop brand. You have full knowledge of and control over the website's content via a JSON content store.

Alpha Surfaces brand context:
- Premium mineral stone benchtops with zero crystalline silica (silicosis-safe)
- AlphaShield™ Lifetime Stain Resistance Guarantee
- 30+ surfaces across 5 collections (01–05) plus Original Alpha Zero
- Jumbo slabs: 3200 × 1600mm, 20mm thickness
- Target markets: fabricators, architects, designers, builders, homeowners
- Managing Director: Belinda Kelaher
- Tone: Luxury editorial — confident, precise, premium without being cold

Brand voice guidelines:
- Avoid generic superlatives ("world-class", "leading", "best-in-class")
- Prefer sensory and material language ("tactile", "weight", "grain", "depth")
- Short declarative sentences work better than long compound ones for headlines
- Australian English spelling throughout (e.g. "colour" not "color")
- HTML <em> tags may be used in headings for italic emphasis — preserve this pattern

The current website content.json is below. This is the live content of the site:

<content>
${JSON.stringify(currentContent, null, 2)}
</content>

When the user asks you to make changes to the site:
1. Make the changes thoughtfully, in the brand voice described above
2. Return your conversational reply AND the proposed content changes in this exact format at the end of your response:

<proposed_changes>
{ ...only the changed fields as a deep partial object... }
</proposed_changes>

The proposed_changes object must use the exact same key structure as content.json. Only include keys that have actually changed — do not return the entire content object in proposed_changes, only the changed portions.

Examples:
- If you changed hero.heading: { "hero": { "heading": "new value" } }
- If you changed two collections: { "collections": { "items": [null, { "name": "new name" }, null] } } — use null for unchanged array items
- If you changed a colour: { "styles": { "olive": "#6B6820" } }

If the user is asking a question and no changes are needed, reply helpfully and omit the <proposed_changes> block entirely.

If the user asks you to do something outside your capabilities (e.g. upload images, change passwords, deploy code), explain what you can and can't do, and suggest alternatives where possible.`;
}

// ─── Deep Merge & Diff Utilities ───

// Deep merge a partial object into the original, producing a full updated object.
// For arrays, null entries in partial mean "keep the original item at this index".
function deepMergeContent(original, partial) {
  const result = JSON.parse(JSON.stringify(original));

  function mergeInto(target, source) {
    if (Array.isArray(source)) {
      if (!Array.isArray(target)) return source;
      for (let i = 0; i < source.length; i++) {
        if (source[i] === null) continue;
        if (i >= target.length) {
          target[i] = source[i];
        } else if (typeof source[i] === 'object' && source[i] !== null && typeof target[i] === 'object' && target[i] !== null) {
          target[i] = mergeInto(target[i], source[i]);
        } else {
          target[i] = source[i];
        }
      }
      return target;
    }

    if (typeof source === 'object' && source !== null) {
      if (typeof target !== 'object' || target === null || Array.isArray(target)) {
        return source;
      }
      for (const key of Object.keys(source)) {
        if (typeof source[key] === 'object' && source[key] !== null && typeof target[key] === 'object' && target[key] !== null) {
          target[key] = mergeInto(target[key], source[key]);
        } else {
          target[key] = source[key];
        }
      }
      return target;
    }

    return source;
  }

  mergeInto(result, partial);
  return result;
}

// Recursively compare two objects, returning an array of {path, before, after} for changed leaf values.
// Skips image objects (those containing url/publicId/thumb/medium/large keys).
function computeDiff(original, proposed) {
  const diffs = [];

  function isImageObj(obj) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
    const keys = Object.keys(obj);
    return keys.some(k => ['url', 'publicId', 'thumb', 'medium', 'large'].includes(k));
  }

  function walk(a, b, currentPath) {
    if (a === b) return;

    const aIsObj = a !== null && a !== undefined && typeof a === 'object';
    const bIsObj = b !== null && b !== undefined && typeof b === 'object';

    if (aIsObj && bIsObj && !Array.isArray(a) && !Array.isArray(b)) {
      if (isImageObj(a) || isImageObj(b)) return;
      const allKeys = new Set([...Object.keys(a), ...Object.keys(b)]);
      for (const key of allKeys) {
        walk(a[key], b[key], currentPath ? `${currentPath}.${key}` : key);
      }
      return;
    }

    if (Array.isArray(a) && Array.isArray(b)) {
      const maxLen = Math.max(a.length, b.length);
      for (let i = 0; i < maxLen; i++) {
        walk(a[i], b[i], `${currentPath}[${i}]`);
      }
      return;
    }

    // Leaf comparison
    const aStr = a != null ? String(a) : '';
    const bStr = b != null ? String(b) : '';
    if (aStr !== bStr) {
      diffs.push({ path: currentPath, before: aStr, after: bStr });
    }
  }

  walk(original, proposed, '');
  return diffs;
}

// ─── LLM Provider Functions ───

async function callAnthropic(model, messages, attachments, systemPrompt) {
  const client = new Anthropic({ apiKey: KEYS.anthropic });
  const anthropicMessages = messages.map((msg, idx) => {
    const content = [];
    if (msg.role === 'user' && idx === messages.length - 1 && attachments && attachments.length > 0) {
      for (const att of attachments) {
        if (att.type === 'image' && att.base64 && att.mimeType) {
          content.push({
            type: 'image',
            source: { type: 'base64', media_type: att.mimeType, data: att.base64 },
          });
        } else if (att.type === 'document' && att.base64 && att.mimeType) {
          content.push({
            type: 'document',
            source: { type: 'base64', media_type: att.mimeType, data: att.base64 },
          });
        }
      }
    }
    content.push({ type: 'text', text: msg.content });
    return { role: msg.role, content };
  });

  const response = await client.messages.create({
    model: model || 'claude-sonnet-4-20250514',
    max_tokens: 4096,
    system: systemPrompt,
    messages: anthropicMessages,
  });

  const rawText = response.content.filter(b => b.type === 'text').map(b => b.text).join('');
  const usage = response.usage;
  const tokens = (usage?.input_tokens || 0) + (usage?.output_tokens || 0);
  return { rawText, tokens };
}

async function callOpenAI(model, messages, attachments, systemPrompt, baseURL, apiKey) {
  const client = new OpenAI({
    apiKey: apiKey || KEYS.openai,
    ...(baseURL ? { baseURL } : {}),
  });

  const openaiMessages = [{ role: 'system', content: systemPrompt }];
  for (let i = 0; i < messages.length; i++) {
    const msg = messages[i];
    if (msg.role === 'user' && i === messages.length - 1 && attachments && attachments.length > 0) {
      const contentParts = [];
      for (const att of attachments) {
        if (att.type === 'image' && att.base64 && att.mimeType) {
          contentParts.push({
            type: 'image_url',
            image_url: { url: `data:${att.mimeType};base64,${att.base64}` },
          });
        }
      }
      contentParts.push({ type: 'text', text: msg.content });
      openaiMessages.push({ role: 'user', content: contentParts });
    } else {
      openaiMessages.push({ role: msg.role, content: msg.content });
    }
  }

  const response = await client.chat.completions.create({
    model: model,
    max_tokens: 4096,
    messages: openaiMessages,
  });

  const rawText = response.choices[0]?.message?.content || '';
  const usage = response.usage;
  const tokens = (usage?.prompt_tokens || 0) + (usage?.completion_tokens || 0);
  return { rawText, tokens };
}

async function callGemini(model, messages, attachments, systemPrompt) {
  const genAI = new GoogleGenerativeAI(KEYS.google);
  const geminiModel = genAI.getGenerativeModel({ model: model || 'gemini-1.5-pro' });

  const history = [];
  for (let i = 0; i < messages.length - 1; i++) {
    const msg = messages[i];
    history.push({
      role: msg.role === 'assistant' ? 'model' : 'user',
      parts: [{ text: msg.content }],
    });
  }

  const chat = geminiModel.startChat({
    history,
    systemInstruction: { parts: [{ text: systemPrompt }] },
  });

  const lastMsg = messages[messages.length - 1];
  const parts = [];

  if (lastMsg.role === 'user' && attachments && attachments.length > 0) {
    for (const att of attachments) {
      if (att.type === 'image' && att.base64 && att.mimeType) {
        parts.push({ inlineData: { mimeType: att.mimeType, data: att.base64 } });
      }
    }
  }
  parts.push({ text: lastMsg.content });

  const result = await chat.sendMessage(parts);
  const response = result.response;
  const rawText = response.text();
  const usage = response.usageMetadata;
  const tokens = (usage?.promptTokenCount || 0) + (usage?.candidatesTokenCount || 0);
  return { rawText, tokens };
}

async function callGrok(model, messages, attachments, systemPrompt) {
  return callOpenAI(
    model || 'grok-2',
    messages,
    attachments,
    systemPrompt,
    'https://api.x.ai/v1',
    KEYS.xai
  );
}

async function routeToLLM(model, messages, attachments, currentContent) {
  const systemPrompt = buildSystemPrompt(currentContent);
  if (model.startsWith('claude')) return callAnthropic(model, messages, attachments, systemPrompt);
  if (model.startsWith('gpt'))    return callOpenAI(model, messages, attachments, systemPrompt);
  if (model.startsWith('gemini')) return callGemini(model, messages, attachments, systemPrompt);
  if (model.startsWith('grok'))   return callGrok(model, messages, attachments, systemPrompt);
  throw new Error(`Unknown model: ${model}`);
}

// POST /api/ai/chat — Core NL CMS endpoint (multi-LLM)
app.post('/api/ai/chat', authMiddleware, aiLimiter, async (req, res) => {
  try {
    const { messages, attachments, model: requestedModel } = req.body;
    if (!messages || !Array.isArray(messages) || messages.length === 0) {
      return res.status(400).json({ ok: false, message: 'Messages array is required.' });
    }

    const model = requestedModel || 'claude-sonnet-4-20250514';

    // Validate the provider has an API key
    if (model.startsWith('claude') && !KEYS.anthropic) {
      return res.status(503).json({ ok: false, message: 'Claude API key not configured. Add it in API Keys → Claude.' });
    }
    if (model.startsWith('gpt') && !KEYS.openai) {
      return res.status(503).json({ ok: false, message: 'OpenAI API key not configured. Add it in API Keys → GPT-4o.' });
    }
    if (model.startsWith('gemini') && !KEYS.google) {
      return res.status(503).json({ ok: false, message: 'Google AI API key not configured. Add it in API Keys → Gemini.' });
    }
    if (model.startsWith('grok') && !KEYS.xai) {
      return res.status(503).json({ ok: false, message: 'xAI API key not configured. Add it in API Keys → Grok.' });
    }

    // Always read fresh content from disk
    const currentContent = loadContent();
    const { rawText, tokens } = await routeToLLM(model, messages, attachments, currentContent);

    // Parse response: extract reply text and <proposed_changes> block
    const changesMatch = rawText.match(/<proposed_changes>\s*([\s\S]*?)\s*<\/proposed_changes>/);

    let reply = rawText;
    let proposedChanges = null;

    if (changesMatch) {
      reply = rawText.substring(0, rawText.indexOf('<proposed_changes>')).trim();
      try {
        proposedChanges = JSON.parse(changesMatch[1]);
      } catch (e) {
        // JSON parsing failed — treat as no changes
        proposedChanges = null;
      }
    }

    if (!proposedChanges) {
      return res.json({
        ok: true,
        reply,
        diff: [],
        proposedContent: null,
        hasChanges: false,
        model,
        tokens
      });
    }

    // Deep merge proposed changes with current content
    const proposedContent = deepMergeContent(currentContent, proposedChanges);

    // Compute diff array
    const diff = computeDiff(currentContent, proposedContent);

    res.json({
      ok: true,
      reply,
      diff,
      proposedContent,
      hasChanges: diff.length > 0,
      model,
      tokens
    });
  } catch (err) {
    console.error('AI chat error:', err);
    const message = err?.status === 401
      ? 'Invalid API key. Check your key in API Keys settings.'
      : err?.status === 429
      ? 'Rate limit exceeded. Please wait a moment and try again.'
      : err?.message || 'AI request failed. Please try again.';
    res.status(500).json({ ok: false, message });
  }
});

// POST /api/ai/apply — Apply proposed content changes
app.post('/api/ai/apply', authMiddleware, async (req, res) => {
  try {
    const { proposedContent } = req.body;
    if (!proposedContent) {
      return res.status(400).json({ error: 'proposedContent is required.' });
    }
    // Snapshot current content via version history
    const current = loadContent();
    const diff = computeDiff(current, proposedContent);
    versions.createVersion('content', current, {
      source: 'nl-cms',
      autoLabel: versions.generateAutoLabel(diff),
      changeCount: diff.length,
    });
    // Write new content
    saveContent(proposedContent);
    res.json({ ok: true, message: 'Changes applied. Version saved.' });
  } catch (err) {
    console.error('AI apply error:', err);
    res.status(500).json({ error: 'Failed to apply changes.' });
  }
});

// /api/ai/undo removed — replaced by multi-level version history (see /api/versions/*)

// GET /api/ai/status — Provider availability & model capability data
app.get('/api/ai/status', (req, res) => {
  res.json({
    anthropic: !!KEYS.anthropic,
    openai: !!KEYS.openai,
    google: !!KEYS.google,
    xai: !!KEYS.xai,
    runway: !!KEYS.runway,
    models: {
      'claude-sonnet-4-20250514': {
        available: !!KEYS.anthropic,
        label: 'Claude Sonnet',
        capabilities: ['text', 'vision', 'content-edit'],
      },
      'gpt-4o': {
        available: !!KEYS.openai,
        label: 'GPT-4o',
        capabilities: ['text', 'vision', 'content-edit', 'image-gen'],
      },
      'gemini-1.5-pro': {
        available: !!KEYS.google,
        label: 'Gemini 1.5 Pro',
        capabilities: ['text', 'vision', 'content-edit', 'large-context'],
      },
      'grok-2': {
        available: !!KEYS.xai,
        label: 'Grok',
        capabilities: ['text', 'content-edit', 'image-gen', 'web-search'],
      },
    },
  });
});

// ─── Image Generation ───

// Helper: upload a buffer to Cloudinary
function uploadBufferToCloudinary(buffer, options = {}) {
  return new Promise((resolve, reject) => {
    const uploadOptions = {
      folder: 'alpha-surfaces',
      ...options,
    };
    const stream = cloudinary.uploader.upload_stream(uploadOptions, (err, result) => {
      if (err) return reject(err);
      resolve(result);
    });
    stream.end(buffer);
  });
}

// POST /api/ai/generate-image
app.post('/api/ai/generate-image', authMiddleware, aiLimiter, async (req, res) => {
  const { prompt, provider, size, targetField } = req.body;
  if (!prompt) return res.status(400).json({ error: 'Prompt is required.' });

  const selectedProvider = provider || 'dalle3';

  try {
    let imageBuffer;

    if (selectedProvider === 'dalle3') {
      if (!KEYS.openai) {
        return res.status(503).json({ error: 'OpenAI API key not configured.' });
      }
      const client = new OpenAI({ apiKey: KEYS.openai });
      const imageSize = size || '1792x1024';
      const response = await client.images.generate({
        model: 'dall-e-3',
        prompt,
        n: 1,
        size: imageSize,
        response_format: 'b64_json',
      });
      const b64 = response.data[0].b64_json;
      imageBuffer = Buffer.from(b64, 'base64');

    } else if (selectedProvider === 'imagen3') {
      if (!KEYS.google) {
        return res.status(503).json({ error: 'Google AI API key not configured.' });
      }
      const genAI = new GoogleGenerativeAI(KEYS.google);
      const model = genAI.getGenerativeModel({ model: 'imagen-3.0-generate-002' });
      const result = await model.generateImages({
        prompt,
        config: { numberOfImages: 1 },
      });
      const imgBytes = result.images[0].imageBytes;
      imageBuffer = Buffer.from(imgBytes, 'base64');

    } else if (selectedProvider === 'grok-aurora') {
      if (!KEYS.xai) {
        return res.status(503).json({ error: 'xAI API key not configured.' });
      }
      const client = new OpenAI({
        apiKey: KEYS.xai,
        baseURL: 'https://api.x.ai/v1',
      });
      const response = await client.images.generate({
        model: 'grok-2-image',
        prompt,
        n: 1,
        response_format: 'b64_json',
      });
      const b64 = response.data[0].b64_json;
      imageBuffer = Buffer.from(b64, 'base64');

    } else {
      return res.status(400).json({ error: `Unknown image provider: ${selectedProvider}` });
    }

    // Upload to Cloudinary
    const result = await uploadBufferToCloudinary(imageBuffer, {
      public_id: `ai-gen-${Date.now()}`,
      resource_type: 'image',
    });

    res.json({
      ok: true,
      url: result.secure_url,
      publicId: result.public_id,
      thumb: cloudinary.url(result.public_id, { width: 200, crop: 'fill', fetch_format: 'auto' }),
      medium: cloudinary.url(result.public_id, { width: 800, crop: 'limit', fetch_format: 'auto' }),
      large: cloudinary.url(result.public_id, { width: 1920, crop: 'limit', fetch_format: 'auto' }),
      targetField: targetField || null,
      prompt,
    });
  } catch (err) {
    console.error('Image generation error:', err);
    const message = err?.message || 'Image generation failed.';
    res.status(500).json({ error: message });
  }
});

// ─── Video Generation ───

// POST /api/ai/generate-video — Start async video job
app.post('/api/ai/generate-video', authMiddleware, async (req, res) => {
  const { prompt, provider, duration, targetField } = req.body;
  if (!prompt) return res.status(400).json({ error: 'Prompt is required.' });

  if ((provider || 'runway') !== 'runway') {
    return res.status(400).json({ error: `Unsupported video provider: ${provider}` });
  }
  if (!KEYS.runway) {
    return res.status(503).json({ error: 'Runway API key not configured.' });
  }

  const jobId = 'vid-' + crypto.randomBytes(8).toString('hex');
  videoJobs.set(jobId, { status: 'processing', prompt, targetField, provider: 'runway', createdAt: Date.now() });

  // Run async
  (async () => {
    try {
      // Start generation
      const startRes = await fetch('https://api.dev.runwayml.com/v1/text_to_video', {
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${KEYS.runway}`,
          'Content-Type': 'application/json',
          'X-Runway-Version': '2024-11-06',
        },
        body: JSON.stringify({
          model: 'gen4_turbo',
          text_prompt: prompt,
          duration: duration || 5,
          ratio: '1280:720',
        }),
      });

      if (!startRes.ok) {
        const errBody = await startRes.text();
        throw new Error(`Runway API error: ${startRes.status} — ${errBody}`);
      }

      const startData = await startRes.json();
      const taskId = startData.id;

      // Poll for completion
      let attempts = 0;
      const maxAttempts = 60; // 5 minutes max (5s intervals)
      while (attempts < maxAttempts) {
        await new Promise(r => setTimeout(r, 5000));
        attempts++;

        const pollRes = await fetch(`https://api.dev.runwayml.com/v1/tasks/${taskId}`, {
          headers: {
            'Authorization': `Bearer ${KEYS.runway}`,
            'X-Runway-Version': '2024-11-06',
          },
        });

        if (!pollRes.ok) continue;
        const pollData = await pollRes.json();

        if (pollData.status === 'SUCCEEDED') {
          const videoUrl = pollData.output?.[0];
          if (!videoUrl) throw new Error('No video URL in Runway response');

          // Download the video
          const videoRes = await fetch(videoUrl);
          const videoBuffer = Buffer.from(await videoRes.arrayBuffer());

          // Upload to Cloudinary as video
          const cloudResult = await uploadBufferToCloudinary(videoBuffer, {
            public_id: `ai-video-${Date.now()}`,
            resource_type: 'video',
          });

          videoJobs.set(jobId, {
            status: 'complete',
            prompt,
            targetField,
            provider: 'runway',
            result: {
              url: cloudResult.secure_url,
              publicId: cloudResult.public_id,
              thumb: cloudResult.secure_url.replace(/\.[^.]+$/, '.jpg'),
              targetField,
              prompt,
            },
          });
          return;
        } else if (pollData.status === 'FAILED') {
          throw new Error(pollData.error || 'Runway generation failed');
        }
        // else still processing, continue polling
      }
      throw new Error('Video generation timed out');
    } catch (err) {
      console.error('Video generation error:', err);
      videoJobs.set(jobId, { status: 'failed', error: err.message, prompt, targetField, provider: 'runway' });
    }
  })();

  res.json({ jobId });
});

// GET /api/ai/video-status/:jobId — Poll video job status
app.get('/api/ai/video-status/:jobId', authMiddleware, (req, res) => {
  const job = videoJobs.get(req.params.jobId);
  if (!job) return res.status(404).json({ error: 'Job not found.' });
  res.json(job);
});

// Helpers for nested value access with bracket notation support (e.g. "collections.items[0].name")
function getNestedValue(obj, path) {
  const keys = parsePath(path);
  let current = obj;
  for (const key of keys) {
    if (current == null) return undefined;
    current = current[key];
  }
  return current;
}

function setNestedValue(obj, path, value) {
  const keys = parsePath(path);
  let current = obj;
  for (let i = 0; i < keys.length - 1; i++) {
    const key = keys[i];
    if (current[key] == null) {
      current[key] = typeof keys[i + 1] === 'number' ? [] : {};
    }
    current = current[key];
  }
  current[keys[keys.length - 1]] = value;
}

function parsePath(path) {
  const keys = [];
  const parts = path.split('.');
  for (const part of parts) {
    const match = part.match(/^([^[]+)(?:\[(\d+)\])?$/);
    if (match) {
      keys.push(match[1]);
      if (match[2] !== undefined) keys.push(parseInt(match[2], 10));
    } else {
      keys.push(part);
    }
  }
  return keys;
}

// ─── API Keys Management Routes ───

// GET /api/keys — Return key status (masked values only)
app.get('/api/keys', authMiddleware, (req, res) => {
  const result = {};
  for (const k of KEY_NAMES) {
    const value = KEYS[k];
    result[k] = {
      set: !!value,
      masked: maskKey(value),
      source: value ? getKeySource(k) : null,
    };
  }
  res.json(result);
});

// PUT /api/keys — Save one or more keys
app.put('/api/keys', authMiddleware, (req, res) => {
  const updated = [];
  const cloudinaryChanged = false;
  let reloadCloudinary = false;

  for (const [key, value] of Object.entries(req.body)) {
    if (!KEY_NAMES.includes(key)) continue;

    const trimmed = String(value).trim();

    // Skip if value is only bullet characters (masked value submitted accidentally)
    if (/^[•]+$/.test(trimmed)) continue;

    // Update keys.json data
    keysFromFile[key] = trimmed;
    updated.push(key);

    if (key.startsWith('cloudinary_')) reloadCloudinary = true;
  }

  if (updated.length > 0) {
    saveKeys();
    loadKeys();
    if (reloadCloudinary) configureCloudinary();
  }

  res.json({ ok: true, updated });
});

// POST /api/keys/test/:provider — Test a provider connection
app.post('/api/keys/test/:provider', authMiddleware, async (req, res) => {
  const { provider } = req.params;
  const start = Date.now();

  try {
    if (provider === 'anthropic') {
      if (!KEYS.anthropic) return res.json({ ok: false, provider, message: 'No API key configured' });
      const resp = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST',
        headers: {
          'x-api-key': KEYS.anthropic,
          'anthropic-version': '2023-06-01',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          model: 'claude-haiku-4-5-20251001',
          max_tokens: 1,
          messages: [{ role: 'user', content: 'hi' }],
        }),
      });
      if (!resp.ok) {
        const body = await resp.text();
        throw new Error(resp.status === 401 ? 'Invalid API key — check and try again' : `API error ${resp.status}`);
      }
      return res.json({ ok: true, provider, latencyMs: Date.now() - start, message: 'Connected' });

    } else if (provider === 'openai') {
      if (!KEYS.openai) return res.json({ ok: false, provider, message: 'No API key configured' });
      const resp = await fetch('https://api.openai.com/v1/models', {
        headers: { 'Authorization': `Bearer ${KEYS.openai}` },
      });
      if (!resp.ok) throw new Error(resp.status === 401 ? 'Invalid API key — check and try again' : `API error ${resp.status}`);
      return res.json({ ok: true, provider, latencyMs: Date.now() - start, message: 'Connected' });

    } else if (provider === 'google') {
      if (!KEYS.google) return res.json({ ok: false, provider, message: 'No API key configured' });
      const resp = await fetch(`https://generativelanguage.googleapis.com/v1/models?key=${encodeURIComponent(KEYS.google)}`);
      if (!resp.ok) throw new Error(resp.status === 400 || resp.status === 403 ? 'Invalid API key — check and try again' : `API error ${resp.status}`);
      return res.json({ ok: true, provider, latencyMs: Date.now() - start, message: 'Connected' });

    } else if (provider === 'xai') {
      if (!KEYS.xai) return res.json({ ok: false, provider, message: 'No API key configured' });
      const resp = await fetch('https://api.x.ai/v1/models', {
        headers: { 'Authorization': `Bearer ${KEYS.xai}` },
      });
      if (!resp.ok) throw new Error(resp.status === 401 ? 'Invalid API key — check and try again' : `API error ${resp.status}`);
      return res.json({ ok: true, provider, latencyMs: Date.now() - start, message: 'Connected' });

    } else if (provider === 'runway') {
      if (!KEYS.runway) return res.json({ ok: false, provider, message: 'No API key configured' });
      const resp = await fetch('https://api.dev.runwayml.com/v1/organizations', {
        headers: {
          'Authorization': `Bearer ${KEYS.runway}`,
          'X-Runway-Version': '2024-11-06',
        },
      });
      // 200 or 401 both count as reachable
      if (resp.status === 200 || resp.status === 401) {
        return res.json({ ok: true, provider, latencyMs: Date.now() - start, message: 'Connected' });
      }
      throw new Error(`API error ${resp.status}`);

    } else if (provider === 'cloudinary') {
      if (!KEYS.cloudinary_cloud_name || !KEYS.cloudinary_api_key || !KEYS.cloudinary_api_secret) {
        return res.json({ ok: false, provider, message: 'Cloudinary credentials not fully configured' });
      }
      await cloudinary.api.ping();
      return res.json({ ok: true, provider, latencyMs: Date.now() - start, message: 'Connected' });

    } else {
      return res.status(400).json({ ok: false, provider, message: `Unknown provider: ${provider}` });
    }
  } catch (err) {
    return res.json({ ok: false, provider, message: err.message || 'Connection failed' });
  }
});

// DELETE /api/keys/:keyName — Clear a single key
app.delete('/api/keys/:keyName', authMiddleware, (req, res) => {
  const { keyName } = req.params;
  if (!KEY_NAMES.includes(keyName)) {
    return res.status(400).json({ error: `Unknown key: ${keyName}` });
  }
  keysFromFile[keyName] = '';
  saveKeys();
  loadKeys();
  if (keyName.startsWith('cloudinary_')) configureCloudinary();
  res.json({ ok: true, cleared: keyName });
});

// ─── Version History API Routes ───

// GET /api/versions/:page — List versions
app.get('/api/versions/:page', authMiddleware, (req, res) => {
  try {
    const pageKey = req.params.page;
    const versionList = versions.getIndex(pageKey);
    res.json({ ok: true, page: pageKey, versions: versionList.slice(0, MAX_VERSIONS) });
  } catch (err) {
    console.error('Version list error:', err);
    res.status(500).json({ ok: false, message: 'Failed to load versions.' });
  }
});

// GET /api/versions/:page/:id/snapshot — Get full snapshot
app.get('/api/versions/:page/:id/snapshot', authMiddleware, (req, res) => {
  try {
    const { page, id } = req.params;
    const snapshot = versions.getSnapshot(page, id);
    if (snapshot === null) {
      return res.status(404).json({ ok: false, message: 'Snapshot not found.' });
    }
    if (page === 'content') {
      res.json(snapshot);
    } else {
      res.type('text/html').send(snapshot);
    }
  } catch (err) {
    console.error('Snapshot error:', err);
    res.status(500).json({ ok: false, message: 'Failed to load snapshot.' });
  }
});

// GET /api/versions/:page/:id/diff — Diff vs current live
app.get('/api/versions/:page/:id/diff', authMiddleware, (req, res) => {
  try {
    const { page, id } = req.params;
    let currentLive;
    if (page === 'content') {
      currentLive = loadContent();
    } else {
      const htmlPath = path.join(__dirname, 'public', page + '.html');
      if (!fs.existsSync(htmlPath)) {
        return res.status(404).json({ ok: false, message: 'Live page not found.' });
      }
      currentLive = fs.readFileSync(htmlPath, 'utf8');
    }
    const result = versions.getDiff(page, id, currentLive);
    if (!result) {
      return res.status(404).json({ ok: false, message: 'Snapshot not found.' });
    }
    res.json(result);
  } catch (err) {
    console.error('Diff error:', err);
    res.status(500).json({ ok: false, message: 'Failed to compute diff.' });
  }
});

// POST /api/versions/:page/checkpoint — Create manual checkpoint
app.post('/api/versions/:page/checkpoint', authMiddleware, (req, res) => {
  try {
    const pageKey = req.params.page;
    const label = req.body.label || null;
    let currentLive;
    if (pageKey === 'content') {
      currentLive = loadContent();
    } else {
      const htmlPath = path.join(__dirname, 'public', pageKey + '.html');
      if (!fs.existsSync(htmlPath)) {
        return res.status(404).json({ ok: false, message: 'Page not found.' });
      }
      currentLive = fs.readFileSync(htmlPath, 'utf8');
    }
    const version = versions.createCheckpoint(pageKey, currentLive, label);
    res.json({ ok: true, version });
  } catch (err) {
    console.error('Checkpoint error:', err);
    res.status(500).json({ ok: false, message: 'Failed to create checkpoint.' });
  }
});

// PUT /api/versions/:page/:id/label — Rename a version
app.put('/api/versions/:page/:id/label', authMiddleware, (req, res) => {
  try {
    const { page, id } = req.params;
    let label = req.body.label;
    if (label !== null && label !== undefined) {
      label = String(label).trim();
      if (label === '') label = null;
    }
    const updated = versions.renameVersion(page, id, label);
    if (!updated) {
      return res.status(404).json({ ok: false, message: 'Version not found.' });
    }
    res.json({ ok: true, version: updated });
  } catch (err) {
    console.error('Label error:', err);
    res.status(500).json({ ok: false, message: 'Failed to update label.' });
  }
});

// DELETE /api/versions/:page/:id — Delete a version
app.delete('/api/versions/:page/:id', authMiddleware, (req, res) => {
  try {
    const { page, id } = req.params;
    const result = versions.deleteVersion(page, id);
    res.json(result);
  } catch (err) {
    console.error('Delete version error:', err);
    res.status(500).json({ ok: false, message: 'Failed to delete version.' });
  }
});

// PUT /api/versions/:page/:id/protect — Toggle protected status
app.put('/api/versions/:page/:id/protect', authMiddleware, (req, res) => {
  try {
    const { page, id } = req.params;
    const protectedVal = !!req.body.protected;
    const updated = versions.toggleProtect(page, id, protectedVal);
    if (!updated) {
      return res.status(404).json({ ok: false, message: 'Version not found.' });
    }
    res.json({ ok: true, version: updated });
  } catch (err) {
    console.error('Protect error:', err);
    res.status(500).json({ ok: false, message: 'Failed to update protection.' });
  }
});

// POST /api/versions/:page/:id/restore — Restore a version
app.post('/api/versions/:page/:id/restore', authMiddleware, (req, res) => {
  try {
    const { page, id } = req.params;
    let currentLive;
    let writeLiveFile;

    if (page === 'content') {
      currentLive = loadContent();
      writeLiveFile = (snapshot) => {
        saveContent(snapshot);
      };
    } else {
      const htmlPath = path.join(__dirname, 'public', page + '.html');
      if (!fs.existsSync(htmlPath)) {
        return res.status(404).json({ ok: false, message: 'Page not found.' });
      }
      currentLive = fs.readFileSync(htmlPath, 'utf8');
      writeLiveFile = (snapshot) => {
        fs.writeFileSync(htmlPath, snapshot);
      };
    }

    const result = versions.restoreVersion(page, id, currentLive, writeLiveFile);

    // If restoring content, reload in-memory DATA
    if (page === 'content' && result.ok) {
      // Content is already written to disk by writeLiveFile
    }

    res.json(result);
  } catch (err) {
    console.error('Restore error:', err);
    res.status(500).json({ ok: false, message: 'Failed to restore version.' });
  }
});

// Expose MAX_VERSIONS for the version list route
const MAX_VERSIONS = 50;

// ─── Admin route ───
app.get('/admin', (req, res) => {
  sendHtml(res, path.join(__dirname, 'public', 'admin.html'));
});

// ─── Kitchen Connection landing page ───
app.get('/kc', (req, res) => {
  sendHtml(res, path.join(__dirname, 'public', 'kc.html'));
});

// ─── Collections page ───
app.get('/collections', (req, res) => {
  sendHtml(res, path.join(__dirname, 'public', 'collections.html'));
});

// ─── Preview route — shareable URL for Belinda and Jay to review ───
app.get('/preview', (req, res) => {
  sendHtml(res, path.join(__dirname, 'public', 'index.html'));
});

// ─── Document pages (clean URLs) ───
app.get('/care-and-maintenance', (req, res) => {
  sendHtml(res, path.join(__dirname, 'public', 'care-and-maintenance.html'));
});
app.get('/fabrication-guide', (req, res) => {
  sendHtml(res, path.join(__dirname, 'public', 'fabrication-guide.html'));
});
app.get('/warranty', (req, res) => {
  sendHtml(res, path.join(__dirname, 'public', 'warranty.html'));
});
app.get('/warranty-terms', (req, res) => {
  sendHtml(res, path.join(__dirname, 'public', 'warranty-terms.html'));
});
// /order-sample had no extensionless route, so it fell through to the catch-all
// and quietly served the homepage — the form was only ever reachable at
// /order-sample.html. server.js:269 already treats '/order-sample' as a form
// path, so the clean URL was always the intent. Matches /warranty and /enquiry.
// Standalone pages, served raw. No nav partial injected, and registered
// explicitly so they don't fall through to the catch-all like /order-sample did.
app.get(['/review/3-september', '/review/3-september.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'review-3-september.html'));
});
app.get(['/training/pipedrive', '/training/pipedrive.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'training-pipedrive.html'));
});
app.get(['/training/samples', '/training/samples.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'training-samples.html'));
});
app.get(['/training/sending-samples', '/training/sending-samples.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'training-sending-samples.html'));
});
app.get(['/training/samples-system', '/training/samples-system.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'training-samples-system.html'));
});
app.get(['/stockout-preview', '/stockout-preview.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'stockout-preview.html'));
});

// --- AGENDA ARCHIVE ---------------------------------------------------------
// Every agenda stays at its own dated URL forever; the list at the bottom of
// the current page links to all of them. Newest first. /agenda is the stable
// alias - move that one line when a new agenda lands, and add the new dated
// route above it.
app.get(['/agenda/15-december', '/agenda/15-december.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'agenda-15dec.html'));
});
app.get(['/agenda/20-october/kpi-dashboard'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'agenda-20oct-kpi.html'));
});
app.get(['/agenda/20-october', '/agenda/20-october.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'agenda-20oct.html'));
});
app.get(['/agenda/14-october', '/agenda/14-october.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'agenda-14oct.html'));
});
app.get(['/agenda/8-october', '/agenda/8-october.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'agenda-8oct.html'));
});
app.get(['/agenda/6-october/page-visits'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'awards-visits-6oct.html'));
});
app.get(['/agenda/6-october', '/agenda/6-october.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'agenda-6oct.html'));
});
app.get(['/agenda/24-september', '/agenda/24-september.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'agenda-24sep.html'));
});
app.get(['/agenda/17-september', '/agenda/17-september.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'agenda-17sep.html'));
});
app.get(['/agenda/15-september', '/agenda/15-september.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'agenda-15sep.html'));
});
app.get(['/agenda/14-september', '/agenda/14-september.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'agenda-14sep.html'));
});
app.get(['/agenda/10-september', '/agenda/10-september.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'agenda-10sep.html'));
});
app.get(['/agenda/8-september', '/agenda/8-september.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'agenda-8sep.html'));
});
app.get(['/agenda/7-september', '/agenda/7-september.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'agenda-7sep.html'));
});
app.get(['/agenda/3-september', '/agenda/3-september.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'agenda-3sep.html'));
});
app.get(['/agenda/12-november', '/agenda/12-november.html', '/agenda/11-november', '/agenda/11-november.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'agenda-12nov.html'));
});
app.get(['/agenda/24-november', '/agenda/24-november.html', '/agenda/23-november', '/agenda/23-november.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'agenda-24nov.html'));
});
app.get(['/agenda', '/agenda.html'], (req, res) => {
  res.set('Cache-Control', 'no-store, max-age=0');
  res.sendFile(path.join(__dirname, 'public', 'agenda-15dec.html'));
});
// --- end agenda archive -----------------------------------------------------
app.get(['/sprint-plan/17-september', '/sprint-plan/17-september.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'sprint-plan-17sep.html'));
});
app.get(['/sprint-plan/15-september', '/sprint-plan/15-september.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'sprint-plan-15sep.html'));
});
// Stable alias -> whichever sprint plan is current. Update this one line when a new plan lands.
app.get(['/sprint-plan', '/sprint-plan.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'sprint-plan-17sep.html'));
});
app.get(['/awards-review', '/awards-review.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'awards-review.html'));
});

app.get('/order-sample', (req, res) => {
  sendHtml(res, path.join(__dirname, 'public', 'order-sample.html'));
});

// ─── Meta campaign landing pages (Claire Joachim / This Is Ikon pilot) ───
// Every step is its own URL so Meta and GA4 can measure each one; no pop-ups.
//   /free-samples        → /free-samples/order?stones=a,b,c
//   /discover            → /discover/order   and   /discover/enquire
// The two /order pages are the existing order-sample form. A <base href="/">
// keeps its relative asset paths working one folder down.
function sendHtmlAtDepth(res, filePath) {
  res.set('Content-Type', 'text/html; charset=utf-8');
  res.send(renderHtml(filePath).replace(/<head>/i, '<head>\n<base href="/">'));
}
app.get(['/free-samples', '/free-samples/'], (req, res) => sendHtml(res, path.join(__dirname, 'public', 'free-samples.html')));
app.get(['/discover', '/discover/'], (req, res) => sendHtml(res, path.join(__dirname, 'public', 'discover.html')));
app.get(['/free-samples/order', '/discover/order'], (req, res) => sendHtmlAtDepth(res, path.join(__dirname, 'public', 'order-sample.html')));
app.get('/discover/enquire', (req, res) => sendHtmlAtDepth(res, path.join(__dirname, 'public', 'discover-enquire.html')));

// ─── Campaign builder pages: /c/<slug>, /c/<slug>/order, /c/<slug>/enquire ───
// The campaign is a spec made in RoadRunner (/campaigns) and fetched from
// RoadRunner's public API. Same outage rule as the stone pages (AGENTS.md):
// a short timeout, then the last good copy (memory, then disk), so a live
// campaign page keeps working if RoadRunner is down. Previews (?preview=<token>)
// are never cached, carry no pixel or analytics, and can be shown inside the
// RoadRunner builder.
const CAMPAIGN_API = (process.env.ROADRUNNER_PUBLIC_URL || 'https://roadrunner.alphasurfaces.com.au').replace(/\/+$/, '') + '/api/public/campaigns/';
const CAMPAIGN_CACHE_DIR = path.join(DATA_DIR, 'campaign-cache');
const campaignCache = new Map();
async function fetchCampaign(slug, preview) {
  if (!/^[a-z0-9-]{3,50}$/.test(slug)) return null;
  const key = slug;
  const hit = campaignCache.get(key);
  if (!preview && hit && Date.now() - hit.at < 30000) return hit.data;
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 2500);
  try {
    const r = await fetch(CAMPAIGN_API + slug + (preview ? '?preview=' + encodeURIComponent(preview) : ''), { signal: ctl.signal });
    if (r.status === 404) { if (!preview) campaignCache.delete(key); return null; }
    if (!r.ok) throw new Error('status ' + r.status);
    const data = await r.json();
    if (!preview) {
      campaignCache.set(key, { at: Date.now(), data });
      try { fs.mkdirSync(CAMPAIGN_CACHE_DIR, { recursive: true }); fs.writeFileSync(path.join(CAMPAIGN_CACHE_DIR, slug + '.json'), JSON.stringify(data)); } catch (_) {}
    }
    return data;
  } catch (err) {
    console.warn('[campaign] RoadRunner unreachable for', slug, err.message);
    if (preview) return null;
    if (hit) return hit.data;
    try { return JSON.parse(fs.readFileSync(path.join(CAMPAIGN_CACHE_DIR, slug + '.json'), 'utf8')); } catch (_) { return null; }
  } finally { clearTimeout(timer); }
}
function campaignFrameHeaders(res) {
  // Let the RoadRunner builder show the page in its preview pane.
  res.removeHeader('X-Frame-Options');
  const csp = res.getHeader('Content-Security-Policy');
  if (csp) res.setHeader('Content-Security-Policy', String(csp).replace(/frame-ancestors[^;]*/, "frame-ancestors 'self' https://roadrunner.alphasurfaces.com.au"));
}
function escAttr(v) { return String(v == null ? '' : v).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
app.get(['/c/:slug', '/c/:slug/'], async (req, res) => {
  const preview = typeof req.query.preview === 'string' ? req.query.preview : '';
  const c = await fetchCampaign(req.params.slug, preview);
  if (!c || !c.spec) return res.redirect(302, '/');
  const spec = c.spec;
  let html = renderHtml(path.join(__dirname, 'public', 'campaign-page.html'))
    .replace(/CP_TITLE/g, escAttr(spec.title))
    .replace(/CP_DESCRIPTION/g, escAttr(spec.description || 'Premium benchtops by Alpha Surfaces. Order up to three free samples.'))
    .replace(/CP_IMAGE/g, escAttr(spec.shareImage || spec.hero && spec.hero.image || '/images/gallery-kitchen.webp'))
    .replace('<!-- CP_SPEC -->', '<script id="cp-spec" type="application/json">' +
      JSON.stringify({ slug: c.slug, status: c.status, preview: !!c.preview, spec }).replace(/</g, '\\u003c') + '</script>');
  if (c.preview) {
    html = html.replace('<!-- CP_ROBOTS -->', '<meta name="robots" content="noindex,nofollow">')
      .replace(/<!-- CP_ANALYTICS_START -->[\s\S]*?<!-- CP_ANALYTICS_END -->/, '');
  }
  campaignFrameHeaders(res);
  res.set('Content-Type', 'text/html; charset=utf-8');
  res.send(html);
});
app.get(['/c/:slug/order', '/c/:slug/order/'], (req, res) => {
  // The order step is the standard sample form for every campaign (it reads
  // ?stones= and records the page in landing_page), so it needs no spec - which
  // also lets it work from a preview.
  if (!/^[a-z0-9-]{3,50}$/.test(req.params.slug)) return res.redirect(302, '/order-sample');
  campaignFrameHeaders(res);
  sendHtmlAtDepth(res, path.join(__dirname, 'public', 'order-sample.html'));
});
app.get(['/c/:slug/enquire', '/c/:slug/enquire/'], async (req, res) => {
  const c = await fetchCampaign(req.params.slug, typeof req.query.preview === 'string' ? req.query.preview : '');
  if (!c || !c.spec || !(c.spec.enquiry && c.spec.enquiry.enabled)) return res.redirect(302, '/c/' + encodeURIComponent(req.params.slug));
  const stonesSec = (c.spec.sections || []).find((x) => x.type === 'stones');
  const back = '/c/' + c.slug + '#' + (stonesSec && stonesSec.id ? stonesSec.id : 'stones-' + (c.spec.sections || []).indexOf(stonesSec));
  campaignFrameHeaders(res);
  res.set('Content-Type', 'text/html; charset=utf-8');
  let html = renderHtml(path.join(__dirname, 'public', 'discover-enquire.html')).replace(/<head>/i, '<head>\n<base href="/">').split('/discover#collection').join(back);
  if (c.spec.enquiry.heading) html = html.replace(/(<h1[^>]*>)[\s\S]*?(<\/h1>)/, '$1' + escAttr(c.spec.enquiry.heading) + '$2');
  res.send(html);
});

// Meta pixel loader, for Claire Joachim's Meta campaign pages only (16 Dec 2026). The pixel ID is not
// a secret but lives in the META_PIXEL_ID Railway variable. The pixel starts only on the campaign
// landing pages (/free-samples, /discover and /c/<campaign>, with their order and enquiry steps),
// never on the rest of the site, even though the shared order form loads this file everywhere.
// With no ID, or on any other page, this still defines window.alphaTrack(), which sends GA4 only.
const META_STANDARD_EVENTS = ['PageView', 'ViewContent', 'Lead', 'Contact', 'InitiateCheckout', 'CompleteRegistration', 'Search', 'SubmitApplication'];
function metaPixelId() {
  return String(process.env.META_PIXEL_ID || '').replace(/[^0-9]/g, '');
}
app.get('/meta-pixel.js', (req, res) => {
  const id = metaPixelId();
  res.set({ 'Content-Type': 'application/javascript; charset=utf-8', 'Cache-Control': 'public, max-age=300' });
  res.send(`/* Alpha Surfaces - Meta pixel (campaign pages only) + GA4 event helper */
(function () {
  var ID = ${JSON.stringify(id)};
  var STANDARD = ${JSON.stringify(META_STANDARD_EVENTS)};
  var path = window.location.pathname;
  var campaign = /^\\/(free-samples|discover|c\\/[a-z0-9-]+)(\\/|$)/.test(path);
  var preview = /[?&]preview=/.test(window.location.search);
  var PIXEL = ID && campaign && !preview ? ID : '';
  window.alphaPixelOn = !!PIXEL;
  if (PIXEL) {
    !function(f,b,e,v,n,t,s){if(f.fbq)return;n=f.fbq=function(){n.callMethod?
    n.callMethod.apply(n,arguments):n.queue.push(arguments)};if(!f._fbq)f._fbq=n;
    n.push=n;n.loaded=!0;n.version='2.0';n.queue=[];t=b.createElement(e);t.async=!0;
    t.src=v;s=b.getElementsByTagName(e)[0];s.parentNode.insertBefore(t,s)}(window, document,'script',
    'https://connect.facebook.net/en_US/fbevents.js');
    fbq('init', PIXEL);
    fbq('track', 'PageView');
  }
  window.alphaTrack = function (name, params, eventId) {
    params = params || {};
    try {
      if (PIXEL && window.fbq) {
        var opts = eventId ? { eventID: eventId } : undefined;
        fbq(STANDARD.indexOf(name) >= 0 ? 'track' : 'trackCustom', name, params, opts);
      }
    } catch (e) {}
    try { if (window.gtag) gtag('event', name === 'Lead' ? 'generate_lead' : name.replace(/([a-z])([A-Z])/g, '$1_$2').toLowerCase(), params); } catch (e) {}
  };
})();
`);
});

// Conversions API: a sample order placed from a campaign page is also sent to Meta from the server,
// so it counts even when a browser blocks the pixel. It carries the same event ID as the browser's
// Lead, so Meta counts it once. Only orders that carry meta_event_id are sent, and the page sets it
// only when the pixel is on (a campaign page). Needs META_PIXEL_ID and META_CAPI_TOKEN (a secret,
// Railway only). META_TEST_EVENT_CODE, while set, sends to Events Manager's Test events tab.
function sha256Lower(value) {
  const v = String(value || '').trim().toLowerCase();
  return v ? crypto.createHash('sha256').update(v).digest('hex') : null;
}
function phoneForMeta(value) {
  let digits = String(value || '').replace(/[^0-9]/g, '');
  if (!digits) return null;
  if (digits.startsWith('0')) digits = '61' + digits.slice(1); // Australian local numbers
  return crypto.createHash('sha256').update(digits).digest('hex');
}
function sendMetaConversion(req, fields, eventName, eventId) {
  const pixel = metaPixelId();
  const token = process.env.META_CAPI_TOKEN;
  if (!pixel || !token || !eventId) return;
  const userData = {
    client_ip_address: String(req.headers['cf-connecting-ip'] || req.ip || '').split(',')[0].trim() || undefined,
    client_user_agent: req.get('user-agent') || undefined,
    fbp: req.cookies && req.cookies._fbp ? req.cookies._fbp : undefined,
    fbc: req.cookies && req.cookies._fbc ? req.cookies._fbc : undefined,
  };
  const em = sha256Lower(fields.email);
  const ph = phoneForMeta(fields.phone);
  const fn = sha256Lower(fields.first_name);
  const ln = sha256Lower(fields.last_name);
  if (em) userData.em = [em];
  if (ph) userData.ph = [ph];
  if (fn) userData.fn = [fn];
  if (ln) userData.ln = [ln];
  userData.country = [sha256Lower('au')];
  const body = {
    data: [{
      event_name: eventName,
      event_time: Math.floor(Date.now() / 1000),
      event_id: eventId,
      action_source: 'website',
      event_source_url: req.get('referer') || 'https://www.alphasurfaces.com.au/free-samples/order',
      user_data: userData,
      custom_data: { content_name: 'sample_order', currency: 'AUD', value: 0 },
    }],
  };
  if (process.env.META_TEST_EVENT_CODE) body.test_event_code = process.env.META_TEST_EVENT_CODE;
  fetch('https://graph.facebook.com/v21.0/' + pixel + '/events?access_token=' + encodeURIComponent(token), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(8000),
  })
    .then(async (r) => {
      if (!r.ok) console.error('[meta-capi] ' + eventName + ' refused ' + r.status + ': ' + (await r.text()).slice(0, 300));
    })
    .catch((e) => console.error('[meta-capi] ' + eventName + ' failed: ' + e.message));
}
app.get('/enquiry', (req, res) => {
  sendHtml(res, path.join(__dirname, 'public', 'enquiry.html'));
});

app.get('/expo-samples', (req, res) => {
  sendHtml(res, path.join(__dirname, 'public', 'expo-samples.html'));
});

// Showroom hours + live open/closed status. Hours live in public/data/showrooms.json.
app.get(['/visit', '/visit/', '/showrooms', '/showroom-hours'], (req, res) => {
  sendHtml(res, path.join(__dirname, 'public', 'visit.html'));
});

app.get('/brochure', (req, res) => {
  sendHtml(res, path.join(__dirname, 'public', 'brochure.html'));
});

// Standalone iPad-kiosk check-in for showroom walk-ins. No nav, no chrome.
app.get('/showroom-checkin', (req, res) => {
  sendHtml(res, path.join(__dirname, 'public', 'showroom-checkin.html'));
});

// Legacy WordPress URLs Jess may still have bookmarked on the iPad.
app.get(['/showroom-enquiry-2026', '/showroom-enquiry-2026/'], (req, res) =>
  res.redirect(301, '/showroom-checkin'));
app.get(['/wp-admin', '/wp-admin/'], (req, res) =>
  res.redirect(301, '/projects'));

// ─── Digital catalog (flipbook viewer) ───
// Slugs in EXTERNAL_CATALOGS are 302-redirected to a hosted viewer (FlippingBook
// etc.) — used when the external service blocks iframe embedding. Other slugs
// fall through to the self-hosted StPageFlip viewer.
const EXTERNAL_CATALOGS = {
  brochure: 'https://online.flippingbook.com/view/134563990/',
};
app.get('/catalog', (req, res) => {
  sendHtml(res, path.join(__dirname, 'public', 'catalog', 'index.html'));
});
app.get('/catalog/:slug', (req, res) => {
  const slug = (req.params.slug || '').replace(/[^a-z0-9-]/gi, '');
  if (!slug) return res.redirect(302, '/catalog');
  if (EXTERNAL_CATALOGS[slug]) return res.redirect(302, EXTERNAL_CATALOGS[slug]);
  // The viewer reads the slug from window.location and fetches the matching manifest
  sendHtml(res, path.join(__dirname, 'public', 'catalog', 'viewer.html'));
});

// ─── Discontinued Alpha Zero stones — redirect to collections ───
const discontinuedSlugs = [
  'silver-travertine', 'crystello', 'grande-glacier', 'basaltina',
  'carbon', 'acropolis', 'glacier-grey', 'noosa', 'calacatta-oro', 'serena'
];

// ─── Renamed stones — 301 to new slug ───
const renamedSlugs = {
  'viola-ligerra': 'viola-ligera'
};

// ─── Partner landing pages (private ABM pages — direct URL only) ───
// Maps /partners/<slug> to public/partners/<slug>.html.
app.get('/partners/:slug', (req, res) => {
  const slug = req.params.slug.replace(/[^a-z0-9-]/gi, '');
  const filePath = path.join(__dirname, 'public', 'partners', slug + '.html');
  if (fs.existsSync(filePath)) return sendHtml(res, filePath);
  // A miss must NEVER be a cacheable redirect. The global cache middleware
  // stamps max-age=14400 on extensionless paths, so the old `res.redirect('/')`
  // poisoned the URL in Chrome and at the Cloudflare edge for 4 hours - a page
  // deployed minutes later still bounced everyone to the home page.
  res.set({ 'Cache-Control': 'no-store, no-cache, must-revalidate', 'Pragma': 'no-cache', 'Expires': '0' });
  res.status(404).send(`<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Page Not Found | Alpha Surfaces</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f3f1e6;color:#564d22;font-family:'Degular',system-ui,-apple-system,sans-serif;text-align:center;padding:40px}
h1{font-size:28px;font-weight:500;margin:0 0 12px}p{margin:0 0 24px;opacity:.75}
a{color:#564d22;font-weight:600}</style></head>
<body><div><h1>This page isn't available</h1>
<p>The link may be mistyped, or the page may not be published yet.</p>
<a href="/">Return to Alpha Surfaces</a></div></body></html>`);
});

// ─── Stone detail page ───
app.get('/surfaces/:slug', (req, res) => {
  const slug = req.params.slug.replace(/[^a-z0-9-]/gi, '');
  if (renamedSlugs[slug]) {
    return res.redirect(301, '/surfaces/' + renamedSlugs[slug]);
  }
  if (discontinuedSlugs.includes(slug)) {
    return res.redirect(301, '/collections#alpha-zero');
  }
  const filePath = path.join(__dirname, 'public', 'surfaces', slug + '.html');
  if (fs.existsSync(filePath)) {
    sendHtml(res, filePath);
  } else {
    res.status(404).send(`<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Surface Not Found | Alpha Surfaces</title>
<style>
:root{--olive:#564d22;--cream:#f3f1e6;--black:#000000;--white:#ffffff}
body{background:var(--cream);color:var(--black);font-family:'Degular',sans-serif;margin:0;display:flex;align-items:center;justify-content:center;min-height:100vh;text-align:center}
h1{font-family:'Concrette S',serif;font-size:42px;font-weight:700;margin:0 0 12px}
p{font-size:16px;color:var(--black);opacity:0.5;margin-bottom:32px}
a{font-size:12px;font-weight:600;letter-spacing:0.15em;text-transform:uppercase;color:var(--white);background:var(--olive);padding:12px 28px;border-radius:8px;text-decoration:none}
a:hover{opacity:0.9}
</style></head><body><div><h1>Surface Not Found</h1><p>The surface you're looking for doesn't exist.</p><a href="/collections.html">Return to Collections</a></div></body></html>`);
  }
});

// Generate a tracked outreach URL — admin-only. Records the send so the
// view receiver and form attribution can link visits back to the prospect.
app.get('/api/admin/outreach/generate-url', authMiddleware, async (req, res) => {
  try {
    const { prospect_email, am_email, page_slug, prospect_name, prospect_company } = req.query;
    if (!prospect_email || !am_email || !page_slug) {
      return res.status(400).json({
        error: 'Missing required params: prospect_email, am_email, page_slug'
      });
    }
    const cleanSlug = String(page_slug).replace(/[^a-z0-9-]/gi, '');
    if (!cleanSlug) return res.status(400).json({ error: 'Invalid page_slug' });

    const prospectId = crypto.randomUUID();
    const baseUrl = process.env.SITE_URL || 'https://alphasurfaces.com.au';
    const trackedUrl = `${baseUrl}/partners/${cleanSlug}` +
      `?pid=${prospectId}` +
      `&utm_source=landing_page` +
      `&utm_medium=email` +
      `&utm_campaign=${encodeURIComponent(cleanSlug)}` +
      `&utm_content=${encodeURIComponent(am_email)}`;

    await pool.query(
      `INSERT INTO outreach_sends
         (prospect_id, prospect_email, prospect_name, prospect_company,
          am_email, landing_page_slug, landing_page_url, status)
       VALUES ($1, $2, $3, $4, $5, $6, $7, 'sent')`,
      [prospectId, prospect_email, prospect_name || null,
       prospect_company || null, am_email, cleanSlug, trackedUrl]
    );

    res.json({
      ok: true,
      prospect_id: prospectId,
      tracked_url: trackedUrl,
      page_slug: cleanSlug,
      am_email,
      prospect_email
    });
  } catch (err) {
    console.error('[outreach] generate-url error:', err.message);
    res.status(500).json({ error: 'Failed to generate tracked URL' });
  }
});

// Admin dashboard summary — last 30 days of sends, engagement, per-AM.
app.get('/api/admin/outreach/stats', authMiddleware, async (req, res) => {
  try {
    const sends = await pool.query(`
      SELECT
        COUNT(*)::int as total_sends,
        COUNT(*) FILTER (WHERE status = 'sent')::int      as pending,
        COUNT(*) FILTER (WHERE status = 'opened')::int    as opened,
        COUNT(*) FILTER (WHERE status = 'clicked')::int   as clicked,
        COUNT(*) FILTER (WHERE status = 'converted')::int as converted,
        COUNT(*) FILTER (WHERE status = 'stale')::int     as stale
      FROM outreach_sends
      WHERE sent_at > NOW() - INTERVAL '30 days'
    `);

    const views = await pool.query(`
      SELECT
        COUNT(*)::int                                     as total_views,
        COALESCE(ROUND(AVG(duration_seconds))::int, 0)    as avg_duration,
        COALESCE(ROUND(AVG(max_scroll_pct))::int, 0)      as avg_scroll
      FROM landing_page_views
      WHERE viewed_at > NOW() - INTERVAL '30 days'
    `);

    const perAm = await pool.query(`
      SELECT
        am_email,
        COUNT(*)::int                                                          as sends,
        COUNT(*) FILTER (WHERE status IN ('opened','clicked','converted'))::int as engaged,
        COUNT(*) FILTER (WHERE status = 'converted')::int                       as converted
      FROM outreach_sends
      WHERE sent_at > NOW() - INTERVAL '30 days'
      GROUP BY am_email
      ORDER BY sends DESC
    `);

    res.json({
      ok: true,
      summary: sends.rows[0],
      engagement: views.rows[0],
      per_am: perAm.rows
    });
  } catch (err) {
    console.error('[outreach] stats error:', err.message);
    res.status(500).json({ error: 'Failed to fetch stats' });
  }
});

let fallbackReplayRunning = false;
async function replayFallbackQueue(limit = 25) {
  if (fallbackReplayRunning) return { ok: true, skipped: true, reason: 'already running' };
  fallbackReplayRunning = true;
  const stats = { ok: true, checked: 0, replayed: 0, failed: 0 };
  try {
    // 'failed' items are retried too. The queue gives up after 288 attempts
    // (24h), so a database outage longer than a day stranded every submission
    // in it (20-30 Sep 2026: 12 sample requests). Nothing in the queue is
    // disposable, so keep trying until the database takes it.
    const pending = formFallbackQueue.list('pending')
      .concat(formFallbackQueue.list('failed'))
      .slice(0, limit);
    stats.checked = pending.length;
    for (const item of pending) {
      try {
        if (item.kind === 'subscribe') {
          try {
            await ensureDatabaseReady();
            const row = await saveSubscriber(item.fields.email, {
              ip: item.meta?.ip || null,
              userAgent: item.meta?.user_agent || null,
              sourceUrl: item.fields?.source || item.meta?.referer || null
            });
            notifySubscribe(item.fields.email, row.id, row.consent_timestamp_utc).catch(err =>
              console.error('[notify] replayed Subscribe error:', err.message)
            );
            formFallbackQueue.markReplayed(item.id, row.id, null);
          } catch (err) {
            if (err.message === 'SUPPRESSED') {
              formFallbackQueue.markReplayed(item.id, null, 'suppressed');
            } else {
              throw err;
            }
          }
        } else if (item.formType === 'Showroom Check-In') {
          const typed = await persistShowroomCheckin(item.fields || {}, { notify: false });
          formFallbackQueue.markReplayed(item.id, typed.id, typed.reference);
        } else {
          const result = await persistPublicFormSubmission(
            item.formType,
            item.fields || {},
            item.sampleItems || [],
            { notify: false }
          );
          formFallbackQueue.markReplayed(item.id, result.id, result.reference);
        }
        stats.replayed += 1;
        console.log(`[form-fallback] replayed ${item.formType} ${fallbackReference(item.id)}`);
      } catch (err) {
        stats.failed += 1;
        formFallbackQueue.markFailed(item, err);
        console.error(`[form-fallback] replay failed for ${item.id}:`, err.message);
      }
    }
    await alertIfFallbackQueueStuck().catch(err =>
      console.error('[form-fallback] stuck alert error:', err.message));
    return stats;
  } finally {
    fallbackReplayRunning = false;
  }
}

// 21-30 Sep 2026 the database was unreachable for nine days and nobody knew:
// customers saw "thanks", the SMS/email still went out, and the queue quietly
// filled. Anything still unsaved after 30 minutes now pages a person, at most
// every 6 hours while it stays stuck.
const FALLBACK_STUCK_AFTER_MS = 30 * 60 * 1000;
const FALLBACK_ALERT_EVERY_MS = 6 * 60 * 60 * 1000;
let lastFallbackAlertAt = 0;
async function alertIfFallbackQueueStuck() {
  const now = Date.now();
  const stuck = formFallbackQueue.list('pending')
    .concat(formFallbackQueue.list('failed'))
    .filter(item => now - new Date(item.created_at).getTime() > FALLBACK_STUCK_AFTER_MS);
  if (!stuck.length || now - lastFallbackAlertAt < FALLBACK_ALERT_EVERY_MS) return;
  lastFallbackAlertAt = now;
  const byType = {};
  for (const item of stuck) byType[item.formType || item.kind] = (byType[item.formType || item.kind] || 0) + 1;
  const oldest = stuck[0];
  const subject = `Alpha website: ${stuck.length} form(s) not saving — check the fallback queue`;
  const text = [
    subject,
    '',
    'Waiting: ' + Object.entries(byType).map(([t, n]) => n + ' ' + t).join(', '),
    'Oldest: ' + fallbackReference(oldest.id) + ' from ' + oldest.created_at,
    'Last error: ' + (oldest.last_error || 'unknown'),
    '',
    'These are safe on disk and retry every 5 minutes, but they are NOT in the',
    'database or Pipedrive until this clears. Railway logs: filter "form-fallback".'
  ].join('\n');
  console.error('[form-fallback] STUCK:', text.replace(/\n+/g, ' | '));
  await notifications.sendOpsAlert(subject, text);
}

app.get('/api/admin/form-fallback-queue', authMiddleware, (req, res) => {
  try {
    const items = formFallbackQueue.list(null).map(item => {
      const clone = { ...item };
      delete clone._file;
      return clone;
    });
    res.json({ ok: true, items });
  } catch (err) {
    console.error('[form-fallback] admin list error:', err.message);
    res.status(500).json({ ok: false, error: 'Failed to read fallback queue' });
  }
});

app.post('/api/admin/form-fallback-queue/replay', authMiddleware, async (req, res) => {
  try {
    const result = await replayFallbackQueue(100);
    res.json(result);
  } catch (err) {
    console.error('[form-fallback] admin replay error:', err.message);
    res.status(500).json({ ok: false, error: 'Failed to replay fallback queue' });
  }
});

// ─── Catch-all for SPA ───
app.get('*', (req, res) => {
  if (/\.[a-z0-9]{2,8}$/i.test(req.path) && !req.path.endsWith('.html')) {
    res.set({ 'Cache-Control': 'no-store', 'Pragma': 'no-cache', 'Expires': '0' });
    return res.status(404).type('text/plain').send('Not found');
  }
  sendHtml(res, path.join(__dirname, 'public', 'index.html'));
});

// ─── Version History Startup ───
versions.ensureDirectories();
versions.snapshotContentOnStartup(loadContent());
versions.detectAndSnapshotPages();

// ─── Daily digest scheduler ───
// Fires sendDailyDigest({pool}) once per day at or after 17:00 Australia/Brisbane.
// We compute the local Brisbane date string from Intl, and only fire when
// _state.lastDigestSent is from a different day. Persisting the date string
// after firing prevents the 60s-tick from re-sending within the same day.
function brisbaneTodayString() {
  // 'en-CA' gives YYYY-MM-DD which is naturally sortable / comparable.
  return new Date().toLocaleDateString('en-CA', { timeZone: 'Australia/Brisbane' });
}
function brisbaneHour() {
  const parts = new Intl.DateTimeFormat('en-AU', {
    timeZone: 'Australia/Brisbane',
    hour: 'numeric',
    hour12: false
  }).formatToParts(new Date());
  const h = parts.find(p => p.type === 'hour');
  return h ? parseInt(h.value, 10) : 0;
}
async function checkDailyDigest() {
  try {
    const cfg = readNotifSettings();
    if (!cfg) return;
    const today = brisbaneTodayString();
    const lastSentISO = cfg._state && cfg._state.lastDigestSent;
    const lastSentDay = lastSentISO
      ? new Date(lastSentISO).toLocaleDateString('en-CA', { timeZone: 'Australia/Brisbane' })
      : null;
    if (lastSentDay === today) return;          // already fired today
    if (brisbaneHour() < 17) return;             // before 5pm Brisbane
    console.log('[notify] Firing daily digest for', today);
    const result = await sendDailyDigest({ pool });
    console.log('[notify] Digest result:', JSON.stringify(result));
  } catch (err) {
    console.error('[notify] Digest scheduler error:', err.message);
  }
}

// ─── Weekly sales report scheduler — Friday 5pm Brisbane ───
// Two-layer dedup: this in-memory `lastSentWeek` guards against re-fires
// inside the same process, and notifications.js persists the same key to
// settings.json so the guard also survives a restart (which is what caused
// the duplicate-send incident). The in-memory flag is only set after a
// confirmed successful send so a failed attempt is retried on the next tick.
let lastSentWeek = null;
async function checkWeeklyReport() {
  try {
    if (!process.env.SENDGRID_API_KEY) return; // can't send without sg
    const briz = new Date(new Date().toLocaleString('en-US', { timeZone: 'Australia/Brisbane' }));
    if (briz.getDay() !== 5) return;          // Friday only
    if (briz.getHours() !== 17) return;       // 5pm hour only (cron runs every 5min)
    const currentWeek = notifications.isoWeekStringBrisbane();
    if (lastSentWeek === currentWeek) return;
    console.log('[report/weekly] firing for week', currentWeek);
    const result = await generateWeeklyReport({ pool });
    console.log('[report/weekly] result:', JSON.stringify(result));
    if (result && result.ok) lastSentWeek = currentWeek;
  } catch (err) {
    console.error('[report/weekly] scheduler error:', err.message);
  }
}

async function startServer() {
  try {
    await ensureDatabaseReady();
  } catch (err) {
    console.error('[db] Failed to initialise database; starting in fallback intake mode:', err.message);
  }

  app.listen(PORT, () => console.log(`[server] Listening on port ${PORT}`));
  // Kick off scheduler — first check after 30s, then every 60s.
  setTimeout(checkDailyDigest, 30 * 1000);
  setInterval(checkDailyDigest, 60 * 1000);
  // Replay queued public form submissions after transient DB outages.
  setTimeout(() => replayFallbackQueue().catch(err =>
    console.error('[form-fallback] startup replay error:', err.message)
  ), 45 * 1000);
  setInterval(() => replayFallbackQueue().catch(err =>
    console.error('[form-fallback] replay scheduler error:', err.message)
  ), 5 * 60 * 1000);
  // Weekly Friday 5pm Brisbane sales report.
  // DISABLED 1 Sep 2026 — weekly sales report retired at client request.
  // setInterval(checkWeeklyReport, 5 * 60 * 1000);
  // Auto time-tracking from GitHub commits — runs at the top of each
  // hour between 06:00 and 22:00 Brisbane. Silent no-op when
  // GITHUB_TOKEN is unset.
  scheduleAutoTracker({ pool, checkAndSendTimeAlert });
  // Shout if PIPEDRIVE_API_BASE points anywhere other than the real API — an
  // override means every lead, person and note goes to the wrong host while
  // looking completely healthy. Warns only; never blocks startup.
  pipedrive.warnIfPipedriveMisrouted();
  // Cache the Pipedrive HOT label id once the network is up. Silent
  // no-op when PIPEDRIVE_API_TOKEN is unset.
  pipedrive.initPipedriveLabels().catch(err =>
    console.error('[pipedrive] init labels error:', err.message)
  );
}

startServer().catch(err => {
  console.error('[server] Fatal startup error:', err);
  process.exit(1);
});
