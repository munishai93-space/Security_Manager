#!/usr/bin/env bash
# DEV/TEST ONLY. Creates separate roles and databases on a local PostgreSQL.
# Passwords come from the environment so none live in the repo.
# Usage: SM_MIGRATOR_PASSWORD=... SM_APP_PASSWORD=... scripts/dev_db_setup.sh
set -euo pipefail
: "${SM_MIGRATOR_PASSWORD:?set SM_MIGRATOR_PASSWORD}"
: "${SM_APP_PASSWORD:?set SM_APP_PASSWORD}"
PSQL="${PSQL:-psql -v ON_ERROR_STOP=1}"
$PSQL -v mig_pw="$SM_MIGRATOR_PASSWORD" -v app_pw="$SM_APP_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE sm_migrator LOGIN PASSWORD %L', :'mig_pw')
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='sm_migrator') \gexec
SELECT format('CREATE ROLE sm_app LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE', :'app_pw')
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='sm_app') \gexec
SELECT 'CREATE DATABASE security_manager_dev OWNER sm_migrator'
  WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname='security_manager_dev') \gexec
SELECT 'CREATE DATABASE security_manager_test OWNER sm_migrator'
  WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname='security_manager_test') \gexec
SQL
for db in security_manager_dev security_manager_test; do
  $PSQL -d "$db" -c "REVOKE ALL ON SCHEMA public FROM PUBLIC; GRANT USAGE ON SCHEMA public TO sm_app; GRANT ALL ON SCHEMA public TO sm_migrator;"
done
