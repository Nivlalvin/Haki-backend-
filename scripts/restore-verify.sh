#!/usr/bin/env bash
# Restores a dump into a fresh, throwaway database and proves it is usable:
#  - pg_restore succeeds
#  - the audit hash chain recomputes with zero breaks
#  - if a manifest is given, the dump checksum and each institution's chain head match it
#
#   restore-verify.sh <dump> [manifest.json]
#   PGHOST/PGPORT/PGUSER/PGPASSWORD   a server where a scratch database may be created
set -euo pipefail

dump=$1
manifest=${2:-}
db="restore_drill_$(date +%s)"

if [[ -n "$manifest" ]]; then
  want=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sha256"])' "$manifest")
  have=$(sha256sum "$dump" | cut -d' ' -f1)
  [[ "$want" == "$have" ]] || { echo "FAIL: dump checksum $have does not match manifest $want"; exit 1; }
fi

createdb "$db"
trap 'dropdb --if-exists "$db"' EXIT
# The application role named in grants may not exist here; ownership and ACLs are skipped.
pg_restore --no-owner --no-acl --exit-on-error --dbname="$db" "$dump"

q() { psql -X -A -t -v ON_ERROR_STOP=1 -d "$db" -c "$1"; }
version=unknown
[[ "$(q "select to_regclass('flyway_schema_history') is not null")" == "t" ]] && version=$(q "select max(version) from flyway_schema_history where success")
echo "restored: $(q 'select count(*) from cases') cases, $(q 'select count(*) from audit_log') audit rows, schema version $version"

breaks=$(q "select count(*) from audit_chain_breaks()")
if [[ "$breaks" != "0" ]]; then
  echo "FAIL: $breaks audit chain break(s):"
  q "select institution_id, chain_seq, problem from audit_chain_breaks() limit 20"
  exit 1
fi

if [[ -n "$manifest" ]]; then
  python3 - "$manifest" "$(q "select coalesce(json_agg(json_build_object('institution_id', institution_id, 'chain_seq', chain_seq, 'row_hash', row_hash)), '[]') from audit_chain_heads()")" <<'PY'
import json, sys
want = {h["institution_id"]: h for h in json.load(open(sys.argv[1]))["audit_heads"]}
have = {h["institution_id"]: h for h in json.loads(sys.argv[2])}
bad = [i for i in want if have.get(i, {}).get("row_hash") != want[i]["row_hash"]]
if bad:
    print("FAIL: audit chain head differs from manifest for", bad); sys.exit(1)
print(f"audit heads match manifest for {len(want)} institution(s)")
PY
fi
echo "OK: restore drill passed"
