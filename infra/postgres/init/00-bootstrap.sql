-- Bootstrap roles and databases. Runs once, as the cluster superuser, on first initialisation.
-- No credentials: see docker-compose.yml for the local-only `trust` posture.

CREATE ROLE autonomus LOGIN;          -- schema owner: migrations and DDL only
CREATE ROLE autonomus_app LOGIN;      -- the platform's runtime role: no UPDATE/DELETE on the log

CREATE DATABASE autonomus OWNER autonomus;
CREATE DATABASE autonomus_test OWNER autonomus;
