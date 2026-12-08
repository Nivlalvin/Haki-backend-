// Burst of public submissions, shaped like USSD/SMS callback traffic: short spikes
// of many small requests (a radio announcement, a mass SMS campaign).
// The backend has no USSD endpoint yet; this exercises the public intake path a
// USSD gateway would call, including reference-number allocation under contention
// (one counter row per institution and year).
//
//   k6 run -e BASE_URL=http://127.0.0.1:8080 -e INSTITUTION=inst-a tests/load/public-intake-burst.js
import http from 'k6/http';
import { check } from 'k6';
import { Counter } from 'k6/metrics';
import { BASE, JSON_HEADERS, randomHex } from './lib.js';

const duplicateRefs = new Counter('duplicate_references');
const seen = {};

export const options = {
  scenarios: {
    burst: {
      executor: 'ramping-arrival-rate',
      startRate: 5, timeUnit: '1s', preAllocatedVUs: 50, maxVUs: 300,
      stages: [
        { target: 5, duration: '20s' },    // background
        { target: 150, duration: '10s' },  // spike
        { target: 150, duration: '30s' },
        { target: 5, duration: '10s' },
        { target: 200, duration: '5s' },   // second, sharper spike
        { target: 200, duration: '20s' },
        { target: 0, duration: '10s' },
      ],
    },
  },
  thresholds: {
    http_req_failed: ['rate<0.01'],
    'http_req_duration{name:public_intake}': ['p(95)<800', 'p(99)<2000'],
    checks: ['rate>0.99'],
    duplicate_references: ['count==0'],
  },
};

const INSTITUTION = __ENV.INSTITUTION || 'inst-a';

export default function () {
  const body = {
    subject: `Load test ${randomHex(6)}`,
    text: `Officer at ward office ${Math.floor(Math.random() * 30)} demanded KES ${Math.floor(Math.random() * 50) * 1000} to issue a permit.`,
    anonymous: Math.random() < 0.3,
  };
  if (!body.anonymous) body.submitterContact = '07' + String(Math.floor(Math.random() * 1e8)).padStart(8, '0');
  const r = http.post(`${BASE}/v1/public/${INSTITUTION}/complaints`, JSON.stringify(body), { headers: JSON_HEADERS, tags: { name: 'public_intake' } });
  const ok = check(r, {
    'created': (x) => x.status === 201,
    'reference format': (x) => /^HF-\d{4}-\d{6}$/.test(x.json('reference') || ''),
  });
  if (ok) {
    const ref = r.json('reference');
    if (seen[ref]) duplicateRefs.add(1); // per-VU memory only; the DB unique index is the real guard
    seen[ref] = true;
  }
}
