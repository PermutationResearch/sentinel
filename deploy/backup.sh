#!/bin/sh
# Nightly database copy, kept for 14 days. Run from cron on the server, e.g.
#   15 3 * * * /opt/private-chat/deploy/backup.sh >> /var/log/private-chat-backup.log 2>&1
# Copies stay on the same machine: also copy the backups folder somewhere
# else (another server or a storage bucket), or a dead disk loses both.
set -eu

cd "$(dirname "$0")"
dir="${BACKUP_DIR:-./backups}"
mkdir -p "$dir"
chmod 700 "$dir"

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
out="$dir/sentinel-$stamp.dump"

docker compose exec -T postgres pg_dump -U postgres -Fc sentinel > "$out.partial"
mv "$out.partial" "$out"
chmod 600 "$out"

find "$dir" -name 'sentinel-*.dump' -mtime +14 -delete
echo "backup written: $out"
