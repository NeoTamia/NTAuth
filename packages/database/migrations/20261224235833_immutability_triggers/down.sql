-- Operator rollback only, never applied automatically. Removes the immutability guards.
DROP TRIGGER IF EXISTS audit_events_guarded_delete ON audit_events;
DROP FUNCTION IF EXISTS ntauth_guard_audit_delete();
DROP TRIGGER IF EXISTS iam_policy_versions_immutable_update ON iam_policy_versions;
DROP TRIGGER IF EXISTS audit_events_immutable_update ON audit_events;
DROP FUNCTION IF EXISTS ntauth_reject_update();
-- Lets the migrator apply this migration again.
DELETE FROM drizzle.__drizzle_migrations WHERE name = '20261224235833_immutability_triggers';
