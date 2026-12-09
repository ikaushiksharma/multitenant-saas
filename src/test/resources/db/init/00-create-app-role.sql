-- Creates the RESTRICTED runtime role, before any migration runs.
--
-- THIS FILE IS LOAD-BEARING FOR SECURITY, not boilerplate setup.
--
-- Postgres row-level security is bypassed by two kinds of principal:
--   1. superusers  -- always, unconditionally
--   2. the table owner -- unless the table is declared FORCE ROW LEVEL SECURITY
--
-- Migrations must run as an owner/superuser (they create tables and policies). If the application
-- then connected with those same credentials, EVERY RLS POLICY WOULD BE SILENTLY INERT: the queries
-- would succeed, the tests would pass, and the isolation would not exist. It is a security control
-- that fails open and quietly.
--
-- So the runtime connects as `saas_app`: not a superuser, not the table owner, and therefore fully
-- subject to RLS. Splitting migration credentials from runtime credentials is what makes the
-- isolation real rather than decorative.
CREATE ROLE saas_app WITH LOGIN PASSWORD 'saas_app_password' NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT CONNECT ON DATABASE saas TO saas_app;
GRANT USAGE ON SCHEMA public TO saas_app;
