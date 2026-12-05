#!/bin/sh
set -eu
umask 077

# Local administration uses peer authentication. No superuser password is needed.
# Network access is governed by the separate, read-only pg_hba.conf.
if [ ! -s "$PGDATA/PG_VERSION" ]; then
    initdb -D "$PGDATA" --username=postgres --auth-local=peer --auth-host=reject --encoding=UTF8
fi

exec postgres -D "$PGDATA" \
    -c listen_addresses='*' \
    -c hba_file=/etc/csm-postgres/pg_hba.conf \
    -c password_encryption=scram-sha-256
