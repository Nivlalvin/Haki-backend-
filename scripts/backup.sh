#!/usr/bin/env bash
# Zero-cost encrypted-at-rest backup: compressed custom-format dump plus a manifest
# with the audit-chain head of every institution, optionally pushed to any
# rclone remote (Cloudflare R2 / Backblaze B2 free tiers work).
#
#   PGHOST/PGPORT/PGUSER/PGPASSWORD/PGDATABASE   connection (owner or a read-only backup role)
#   BACKUP_DIR      local directory (default ./backups)
#   BACKUP_REMOTE   optional rclone destination, e.g. r2:hakiflow-backups
#   BACKUP_KEEP     local dumps to keep (default 7)
#
# Keep the manifests somewhere the database cannot write to: comparing a saved
# head hash with GET /v1/audit/verify detects deletion of the newest audit rows.
set -euo pipefail

BACKUP_DIR=${BACKUP_DIR:-./backups}
BACKUP_KEEP=${BACKUP_KEEP:-7}
stamp=$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$BACKUP_DIR"
dump="$BACKUP_DIR/hakiflow-$stamp.dump"
manifest="$BACKUP_DIR/hakiflow-$stamp.manifest.json"

# zstd when the client supports it (PostgreSQL 16+), gzip level 9 otherwise.
if pg_dump --help | grep -q 'zstd'; then compress="zstd:9"; else compress="9"; fi
pg_dump --format=custom --compress="$compress" --no-owner --file="$dump.partial"
mv "$dump.partial" "$dump"

heads=$(psql -X -A -t -v ON_ERROR_STOP=1 -c \
  "select coalesce(json_agg(json_build_object('institution_id', institution_id, 'chain_seq', chain_seq, 'row_hash', row_hash)), '[]') from audit_chain_heads()")
breaks=$(psql -X -A -t -v ON_ERROR_STOP=1 -c "select count(*) from audit_chain_breaks()")
sha=$(sha256sum "$dump" | cut -d' ' -f1)
cat > "$manifest" <<JSON
{"created_at":"$stamp","dump":"$(basename "$dump")","sha256":"$sha","bytes":$(stat -c %s "$dump"),"audit_chain_breaks":$breaks,"audit_heads":$heads}
JSON
echo "backup: $dump ($sha), audit breaks at backup time: $breaks"

if [[ -n "${BACKUP_REMOTE:-}" ]]; then
  rclone copy "$dump" "$BACKUP_REMOTE/dumps/"
  rclone copy "$manifest" "$BACKUP_REMOTE/manifests/"
  echo "uploaded to $BACKUP_REMOTE"
fi

# Local retention only; set lifecycle rules on the bucket for remote retention.
ls -1t "$BACKUP_DIR"/hakiflow-*.dump 2>/dev/null | tail -n +$((BACKUP_KEEP + 1)) | while read -r old; do
  rm -f "$old" "${old%.dump}.manifest.json"
done
