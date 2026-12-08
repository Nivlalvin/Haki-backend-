// Concurrent reads by several institutions under row-level security, with
// deliberate cross-tenant probes. Any probe that returns data is a leak and
// fails the run (threshold cross_tenant_leaks == 0).
//
//   k6 run -e BASE_URL=... -e LOAD_TENANTS='[...]' tests/load/tenant-reads.js
import http from 'k6/http';
import { check } from 'k6';
import { Counter } from 'k6/metrics';
import { BASE, JSON_HEADERS, auth, tenantsFromEnv } from './lib.js';

const leaks = new Counter('cross_tenant_leaks');

export const options = {
  scenarios: {
    reads: { executor: 'constant-vus', vus: Number(__ENV.VUS || 40), duration: __ENV.DURATION || '1m' },
  },
  thresholds: {
    cross_tenant_leaks: ['count==0'],
    'http_req_duration{name:list_cases}': ['p(95)<500'],
    'http_req_duration{name:get_case}': ['p(95)<300'],
    checks: ['rate>0.99'],
  },
};

export function setup() {
  const tenants = tenantsFromEnv();
  if (tenants.length < 2) throw new Error('need at least two institutions in LOAD_TENANTS');
  // Seed a few cases per institution and record their ids.
  for (const t of tenants) {
    for (let i = 0; i < 5; i++) {
      http.post(`${BASE}/v1/public/${t.slug}/complaints`, JSON.stringify({ subject: `Seed ${i}`, text: 'Seed complaint for load testing tenant isolation.' }), { headers: JSON_HEADERS });
    }
    t.caseIds = http.get(`${BASE}/v1/cases`, auth(t.officer, 'list_cases')).json().map((c) => c.id);
  }
  return { tenants };
}

export default function (data) {
  const tenants = data.tenants;
  const me = tenants[(__VU + __ITER) % tenants.length];
  const other = tenants[(__VU + __ITER + 1) % tenants.length];

  const list = http.get(`${BASE}/v1/cases`, auth(me.officer, 'list_cases'));
  check(list, { 'list 200': (r) => r.status === 200 });
  const foreign = new Set(other.caseIds);
  if (list.status === 200 && list.json().some((c) => foreign.has(c.id))) leaks.add(1);

  const own = me.caseIds[__ITER % me.caseIds.length];
  check(http.get(`${BASE}/v1/cases/${own}`, auth(me.officer, 'get_case')), { 'own case 200': (r) => r.status === 200 });

  // Probe: another institution's case id with my token must look like it does not exist.
  const probe = http.get(`${BASE}/v1/cases/${other.caseIds[__ITER % other.caseIds.length]}`, auth(me.officer, 'cross_tenant_probe'));
  if (probe.status !== 404) leaks.add(1);
  check(probe, { 'cross-tenant probe 404': (r) => r.status === 404 });

  const docs = http.get(`${BASE}/v1/cases/${other.caseIds[0]}/documents?include=text`, auth(me.officer, 'cross_tenant_probe'));
  if (docs.status !== 404) leaks.add(1);
}
