-- Bootstrap roles and databases. Runs once, as the cluster superuser, on first initialisation.
-- No credentials: see docker-compose.yml for the local-only `trust` posture.

CREATE ROLE steerme LOGIN;          -- schema owner: migrations and DDL only
CREATE ROLE steerme_app LOGIN;      -- the platform's runtime role: no UPDATE/DELETE on the log

CREATE DATABASE steerme OWNER steerme;
CREATE DATABASE steerme_test OWNER steerme;
