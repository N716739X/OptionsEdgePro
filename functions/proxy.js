const https = require('https');
const http = require('http');

const DEFAULT_ORIGINS = [
  'https://n716739x.github.io',
  'http://localhost:3000',
  'http://localhost:5500',
  'http://localhost:8080',
  'http://localhost:8787',
  'http://127.0.0.1:3000',
  'http://127.0.0.1:5500',
  'http://127.0.0.1:8080',
  'http://127.0.0.1:8787',
];

function corsHeadersFor(origin) {
  const raw = process.env.ALLOWED_ORIGINS;
  const allowed = raw && String(raw).trim()
    ? String(raw).split(',').map(s => s.trim().replace(/\/$/, '')).filter(Boolean)
    : DEFAULT_ORIGINS;
  const headers = {
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, OPTIONS',
    'Content-Type': 'application/json',
    'Vary': 'Origin',
  };
  if (origin && allowed.includes(origin)) headers['Access-Control-Allow-Origin'] = origin;
  return headers;
}

exports.handler = async function(event, context) {
  // MarketData.app API token — set MARKETDATA_TOKEN in Netlify env vars (Site settings → Environment variables)
  const TOKEN = process.env.MARKETDATA_TOKEN;
  const BASE_HOST = 'api.marketdata.app';
  const origin = (event.headers && (event.headers.origin || event.headers.Origin)) || '';
  const corsHeaders = corsHeadersFor(origin);

  if (event.httpMethod === 'OPTIONS') {
    return { statusCode: 200, headers: corsHeaders, body: '' };
  }

  if (!TOKEN) {
    return { statusCode: 500, headers: corsHeaders, body: JSON.stringify({ s: 'error', errmsg: 'Server misconfigured: MARKETDATA_TOKEN is not set' }) };
  }

  const params = { ...(event.queryStringParameters || {}) };
  const mdPath = params.path || '';
  delete params.path;
  // Same allowlist as the Worker proxy: only option-chain reads, never an arbitrary path.
  if (/[\\:@?#]|:\/\/|\.\./.test(mdPath) || !/^options\/(chain|expirations)\/[A-Za-z0-9.\-]{1,15}\/?$/.test(mdPath)) {
    return { statusCode: 400, headers: corsHeaders, body: JSON.stringify({ s: 'error', errmsg: 'Path not allowed' }) };
  }
  delete params.token;
  delete params.apikey;
  params.token = TOKEN;

  const queryStr = Object.entries(params).map(([k,v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');
  const fullPath = `/v1/${mdPath.replace(/\/?$/, '/')}?${queryStr}`;

  console.log('Proxying to:', `https://${BASE_HOST}/v1/${mdPath}`);

  return new Promise((resolve) => {
    const options = {
      hostname: BASE_HOST,
      path: fullPath,
      method: 'GET',
      headers: {
        'Accept': 'application/json',
        'User-Agent': 'MarketWatchPro/1.0'
      }
    };

    const req = https.request(options, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        console.log('Response status:', res.statusCode);
        console.log('Response body:', data.slice(0, 200));
        resolve({
          statusCode: res.statusCode,
          headers: corsHeaders,
          body: data
        });
      });
    });

    req.on('error', (err) => {
      console.error('Request error:', err.message);
      resolve({
        statusCode: 500,
        headers: corsHeaders,
        body: JSON.stringify({ s: 'error', errmsg: err.message })
      });
    });

    req.setTimeout(25000, () => {
      req.destroy();
      resolve({
        statusCode: 504,
        headers: corsHeaders,
        body: JSON.stringify({ s: 'error', errmsg: 'Request timeout' })
      });
    });

    req.end();
  });
};
