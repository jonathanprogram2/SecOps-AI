\getenv secops_password SECOPS_DB_PASSWORD

CREATE ROLE secops_app
    LOGIN
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    PASSWORD :'secops_password';

REVOKE CONNECT ON DATABASE secops FROM PUBLIC;

GRANT CONNECT ON DATABASE secops TO secops_app;
GRANT USAGE ON SCHEMA secops TO secops_app;

GRANT SELECT, INSERT ON
    secops.alerts,
    secops.case_alerts,
    secops.evidence,
    secops.audit_events
TO secops_app;

GRANT SELECT, INSERT, UPDATE
ON secops.cases
TO secops_app;

GRANT SELECT ON secops.schema_migrations
TO secops_app;