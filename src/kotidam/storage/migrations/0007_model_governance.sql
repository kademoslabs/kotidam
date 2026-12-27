-- 0.9: knowing which AI model is in use, whether it was checked, and when a call was withheld.

-- A model call can now end as "blocked": the text looked like an instruction to the
-- model, so it was never sent. SQLite cannot widen a CHECK in place, so the table is
-- rebuilt with every row kept.
CREATE TABLE model_run_new (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    at              TEXT NOT NULL,
    project_id      TEXT REFERENCES project (id) ON DELETE CASCADE,
    adapter         TEXT NOT NULL,
    model           TEXT NOT NULL,
    model_digest    TEXT NOT NULL,
    prompt_version  TEXT NOT NULL,
    retrieved       TEXT NOT NULL,          -- JSON list of requirement ids given as context
    outcome         TEXT NOT NULL CHECK (outcome IN
                        ('accepted', 'abstained', 'rejected', 'error', 'blocked')),
    reject_reason   TEXT NOT NULL DEFAULT '',
    duration_ms     INTEGER NOT NULL,
    input_tokens    INTEGER,
    output_tokens   INTEGER
) STRICT;

INSERT INTO model_run_new
SELECT id, at, project_id, adapter, model, model_digest, prompt_version, retrieved, outcome,
       reject_reason, duration_ms, input_tokens, output_tokens
FROM model_run;

DROP TABLE model_run;

ALTER TABLE model_run_new RENAME TO model_run;

-- The result of the acceptance check for one exact model file (its digest) and one
-- version of the check. Switching the assistant on looks here first.
CREATE TABLE model_check (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    at              TEXT NOT NULL,
    model           TEXT NOT NULL,
    model_digest    TEXT NOT NULL,
    suite_version   TEXT NOT NULL,
    kotidam_version TEXT NOT NULL,
    passed          INTEGER NOT NULL CHECK (passed IN (0, 1)),
    summary         TEXT NOT NULL            -- JSON: counts per kind of case, no prompt text
) STRICT;

CREATE INDEX model_check_by_digest ON model_check (model_digest, suite_version, id);
