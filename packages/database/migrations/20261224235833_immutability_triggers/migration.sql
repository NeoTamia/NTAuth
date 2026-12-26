-- Append-only audit and immutable policy versions (SEC-27), ported from v1 migrations 0017 and 0018.
CREATE FUNCTION ntauth_reject_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% rows are immutable', TG_TABLE_NAME USING ERRCODE = '55000';
END;
$$;
--> statement-breakpoint
CREATE TRIGGER audit_events_immutable_update BEFORE UPDATE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION ntauth_reject_update();
--> statement-breakpoint
CREATE TRIGGER iam_policy_versions_immutable_update BEFORE UPDATE ON iam_policy_versions
  FOR EACH ROW EXECUTE FUNCTION ntauth_reject_update();
--> statement-breakpoint
CREATE FUNCTION ntauth_guard_audit_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF current_setting('ntauth.audit_purge', true) IS DISTINCT FROM 'enabled' THEN
    RAISE EXCEPTION 'audit events can only be deleted by the retention purge' USING ERRCODE = '55000';
  END IF;
  RETURN OLD;
END;
$$;
--> statement-breakpoint
CREATE TRIGGER audit_events_guarded_delete BEFORE DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION ntauth_guard_audit_delete();
