const https = require('https');
const crypto = require('crypto');

function makeJWT(serviceAccount) {
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const claim  = Buffer.from(JSON.stringify({
    iss:   serviceAccount.client_email,
    scope: 'https://www.googleapis.com/auth/datastore',
    aud:   'https://oauth2.googleapis.com/token',
    iat:   now,
    exp:   now + 3600
  })).toString('base64url');

  const toSign = `${header}.${claim}`;
  const sign   = crypto.createSign('SHA256');
  sign.update(toSign);
  const signature = sign.sign(serviceAccount.private_key, 'base64url');
  return `${toSign}.${signature}`;
}

function post(hostname, path, headers, body) {
  return new Promise((resolve, reject) => {
    const req = https.request({ hostname, path, method: 'POST', headers }, res => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => resolve({ status: res.statusCode, body: data }));
    });
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).send('Method Not Allowed');

  const serviceAccount = require('../serviceAccountKey.json');
  const projectId      = serviceAccount.project_id;

  const { id: sessionId = '', var: device = '', taps: tapsRaw = '[]' } = req.body;
  const taps = JSON.parse(tapsRaw);

  // Get OAuth token
  const jwt = makeJWT(serviceAccount);
  const tokenRes = await post(
    'oauth2.googleapis.com',
    '/token',
    { 'Content-Type': 'application/x-www-form-urlencoded' },
    `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=${jwt}`
  );
  const { access_token } = JSON.parse(tokenRes.body);

  // Build batch writes
  const writes = taps.map(tap => {
    const start    = parseInt(tap.startTimestamp) || 0;
    const end      = parseInt(tap.endTimestamp)   || 0;
    const duration = (start > 0 && end > 0) ? end - start : 0;
    return {
      update: {
        name: `projects/${projectId}/databases/(default)/documents/tap_logs/${Date.now()}_${Math.random()}`,
        fields: {
          sessionId:         { stringValue:  sessionId },
          device:            { stringValue:  device },
          tapSequenceNumber: { integerValue: String(tap.tapSequenceNumber  ?? 0) },
          startTimestamp:    { integerValue: String(start) },
          endTimestamp:      { integerValue: String(end) },
          duration:          { integerValue: String(duration) },
          interface:         { stringValue:  tap.interface         ?? '' },
          interfaceSequence: { integerValue: String(tap.interfaceSequence ?? 1) },
        }
      }
    };
  });

  // Single batch request
  const batchRes = await post(
    'firestore.googleapis.com',
    `/v1/projects/${projectId}/databases/(default)/documents:batchWrite`,
    {
      'Content-Type':  'application/json',
      'Authorization': `Bearer ${access_token}`
    },
    JSON.stringify({ writes })
  );

  console.log('Batch:', batchRes.status, batchRes.body);
  res.status(200).send('Data saved successfully');
}