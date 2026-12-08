// Shared helpers for the k6 load scripts.
import http from 'k6/http';
import { check, fail } from 'k6';

export const BASE = __ENV.BASE_URL || 'http://127.0.0.1:8080';
export const JSON_HEADERS = { 'Content-Type': 'application/json' };

export function login(slug, email, password) {
  const r = http.post(`${BASE}/v1/auth/login`, JSON.stringify({ institution: slug, email, password }), { headers: JSON_HEADERS, tags: { name: 'login' } });
  if (r.status !== 200) fail(`login failed for ${email}@${slug}: ${r.status} ${r.body}`);
  return r.json('token');
}

export function auth(token, name) {
  return { headers: { ...JSON_HEADERS, Authorization: `Bearer ${token}` }, tags: { name } };
}

export function randomHex(n) {
  let s = '';
  for (let i = 0; i < n; i++) s += Math.floor(Math.random() * 16).toString(16);
  return s;
}

/**
 * LOAD_TENANTS='[{"slug":"inst-a","adminEmail":"admin@a.ke","adminPassword":"..."}, ...]'
 * (the output of `haki-backend bootstrap`). For each institution an intake officer
 * is created through the admin API, because administrators cannot read cases.
 */
export function tenantsFromEnv() {
  const raw = __ENV.LOAD_TENANTS;
  if (!raw) fail('set LOAD_TENANTS (see tests/load/README.md)');
  return JSON.parse(raw).map((t) => {
    const admin = login(t.slug, t.adminEmail, t.adminPassword);
    const email = `load-${randomHex(8)}@load.test`;
    const password = randomHex(32);
    const r = http.post(`${BASE}/v1/admin/users`, JSON.stringify({ email, displayName: 'Load officer', role: 'intake_officer', password }), auth(admin, 'create_user'));
    check(r, { 'officer created': (x) => x.status === 201 }) || fail(`create officer: ${r.status} ${r.body}`);
    return { slug: t.slug, officer: login(t.slug, email, password) };
  });
}
