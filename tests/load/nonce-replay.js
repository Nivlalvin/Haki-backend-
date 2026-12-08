// Signed-request replay attempts against the AI service (haki-ai).
// Every iteration sends one correctly signed request, then replays it byte for
// byte, then sends a stale and a forged one. Only the first may be accepted.
//
//   k6 run -e AI_URL=http://127.0.0.1:8090 -e AI_KEY_ID=backend -e AI_SECRET=<same secret as the service> tests/load/nonce-replay.js
// The service needs no model for this: with an unreachable provider it answers
// 200 with fallback=manual_triage, which still proves the request was accepted.
import http from 'k6/http';
import crypto from 'k6/crypto';
import { check } from 'k6';
import { Counter } from 'k6/metrics';
import { randomHex } from './lib.js';

const AI = __ENV.AI_URL || 'http://127.0.0.1:8090';
const KEY_ID = __ENV.AI_KEY_ID || 'backend';
const SECRET = __ENV.AI_SECRET;
const PATH = '/v1/tasks/classify';

const replayAccepted = new Counter('replay_accepted');
const forgedAccepted = new Counter('forged_accepted');

export const options = {
  scenarios: { replay: { executor: 'constant-vus', vus: Number(__ENV.VUS || 20), duration: __ENV.DURATION || '1m' } },
  thresholds: {
    replay_accepted: ['count==0'],
    forged_accepted: ['count==0'],
    'http_req_duration{name:replay}': ['p(95)<200'], // rejections must stay cheap under load
    'checks{check:original accepted}': ['rate>0.99'],
  },
};

function signedHeaders(body, ts, nonce, secret) {
  const canonical = ['v1', KEY_ID, String(ts), nonce, 'POST', PATH, crypto.sha256(body, 'hex')].join('\n');
  return {
    'Content-Type': 'application/json',
    'x-hakiflow-key-id': KEY_ID,
    'x-hakiflow-timestamp': String(ts),
    'x-hakiflow-nonce': nonce,
    'x-hakiflow-signature': crypto.hmac('sha256', secret, canonical, 'hex'),
  };
}

export function setup() {
  if (!SECRET) throw new Error('set AI_SECRET to the service signing secret');
}

export default function () {
  const body = JSON.stringify({
    context: { request_id: `load-${randomHex(12)}`, tenant_id: 'load-tenant', actor_id: 'load-user' },
    documents: [{ document_id: 'd1', title: 'Complaint', text: 'The chief demanded KES 5,000 to sign my land form.' }],
    taxonomy: ['bribery', 'land_fraud'],
  });
  const now = Math.floor(Date.now() / 1000);
  const headers = signedHeaders(body, now, randomHex(32), SECRET);

  const first = http.post(`${AI}${PATH}`, body, { headers, tags: { name: 'original' }, timeout: '30s' });
  check(first, { 'original accepted': (r) => r.status === 200 });

  const replay = http.post(`${AI}${PATH}`, body, { headers, tags: { name: 'replay' } });
  if (replay.status < 400) replayAccepted.add(1);
  check(replay, { 'replay rejected': (r) => r.status === 401 });

  const stale = http.post(`${AI}${PATH}`, body, { headers: signedHeaders(body, now - 3600, randomHex(32), SECRET), tags: { name: 'replay' } });
  if (stale.status < 400) replayAccepted.add(1);

  const forged = http.post(`${AI}${PATH}`, body, { headers: signedHeaders(body, now, randomHex(32), SECRET + 'x'), tags: { name: 'replay' } });
  if (forged.status < 400) forgedAccepted.add(1);

  // Same signature, tampered body.
  const tampered = http.post(`${AI}${PATH}`, body.replace('5,000', '50'), { headers: signedHeaders(body, now, randomHex(32), SECRET), tags: { name: 'replay' } });
  if (tampered.status < 400) forgedAccepted.add(1);
}
