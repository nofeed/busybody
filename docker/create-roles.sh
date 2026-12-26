#!/bin/sh
# Runs once, on an empty volume. The superuser is used for nothing else.
set -eu
psql --set ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  --set owner_password="$BUSYBODY_OWNER_PASSWORD" --set app_password="$BUSYBODY_APP_PASSWORD" <<'SQL'
CREATE ROLE busybody_owner LOGIN PASSWORD :'owner_password';
CREATE ROLE busybody_app LOGIN PASSWORD :'app_password';
CREATE DATABASE busybody OWNER busybody_owner;
REVOKE ALL ON DATABASE busybody, postgres, template1 FROM PUBLIC;
GRANT CONNECT ON DATABASE busybody TO busybody_app;
\connect busybody
ALTER SCHEMA public OWNER TO busybody_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO busybody_app;
ALTER DEFAULT PRIVILEGES FOR ROLE busybody_owner
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO busybody_app;
ALTER DEFAULT PRIVILEGES FOR ROLE busybody_owner GRANT USAGE, SELECT ON SEQUENCES TO busybody_app;
SQL
