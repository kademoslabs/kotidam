-- 0.8: closing gaps found by Kotidam's own ASVS and AISVS self-assessment.

-- Only one scan may be running for a project. The rule used to be checked in code alone,
-- where two requests arriving together could both pass it. Any scan still marked as
-- running belongs to a server that has stopped, so it is closed first.
UPDATE scan SET status = 'failed', finished_at = started_at,
    detail = 'Kotidam was upgraded while this scan was marked as running. Run it again.'
WHERE status = 'running';

CREATE UNIQUE INDEX scan_one_running_per_project ON scan (project_id)
WHERE status = 'running' AND kind = 'run';

-- The audit trail is added to and never changed. A program that can write the database
-- file can still remove these rules, so this stops mistakes and casual edits, not a
-- determined local attacker; see the logging section of docs/security-reference.md.
CREATE TRIGGER audit_event_no_update BEFORE UPDATE ON audit_event
BEGIN
    SELECT RAISE(ABORT, 'the audit trail cannot be changed');
END;

CREATE TRIGGER audit_event_no_delete BEFORE DELETE ON audit_event
BEGIN
    SELECT RAISE(ABORT, 'the audit trail cannot be changed');
END;

-- How much text went to the model and came back, as the model runtime counted it.
-- Empty when the runtime did not say.
ALTER TABLE model_run ADD COLUMN input_tokens INTEGER;
ALTER TABLE model_run ADD COLUMN output_tokens INTEGER;
