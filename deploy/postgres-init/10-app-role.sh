#!/bin/sh
# Runs once, when the database folder is first created. Sentinel refuses to
# run as a superuser, so it gets its own role that owns its own database.
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
	-v app_password="$APP_DB_PASSWORD" <<'SQL'
CREATE ROLE sentinel_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE
	PASSWORD :'app_password';
CREATE DATABASE sentinel OWNER sentinel_app;
REVOKE ALL ON DATABASE sentinel FROM PUBLIC;
SQL
