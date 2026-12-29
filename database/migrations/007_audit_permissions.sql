BEGIN;

GRANT SELECT, INSERT
ON secops.audit_events TO secops_app;

REVOKE UPDATE, DELETE, TRUNCATE
ON secops.audit_events FROM secops_app;

INSERT INTO secops.schema_migrations (
    version, description
)
VALUES (
    7, 'Restrict application audit log modifications'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;