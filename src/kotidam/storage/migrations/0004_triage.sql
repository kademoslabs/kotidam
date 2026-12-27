-- M4: what each scan saw, what a person decided about a finding, and optional AI explanations.

-- One row each time a scan reports a finding. Kept even when findings are marked as
-- duplicates of one another, so the original observations are never lost.
CREATE TABLE finding_observation (
    finding_id  TEXT NOT NULL REFERENCES finding (id) ON DELETE CASCADE,
    scan_id     TEXT NOT NULL REFERENCES scan (id) ON DELETE CASCADE,
    severity    TEXT NOT NULL,
    line        INTEGER,
    file_digest TEXT NOT NULL DEFAULT '',   -- SHA-256 of the file as scanned (runs only)
    seen_at     TEXT NOT NULL,
    PRIMARY KEY (finding_id, scan_id)
) STRICT;

INSERT INTO finding_observation (finding_id, scan_id, severity, line, seen_at)
SELECT id, last_scan_id, severity, line, updated_at FROM finding;

-- The current decision about a finding. No row means nobody has decided yet.
-- The rules a decision must satisfy are enforced here as well as in the program.
CREATE TABLE finding_review (
    finding_id      TEXT PRIMARY KEY REFERENCES finding (id) ON DELETE CASCADE,
    project_id      TEXT NOT NULL REFERENCES project (id) ON DELETE CASCADE,
    state           TEXT NOT NULL CHECK (state IN ('confirmed', 'false_positive', 'duplicate',
                        'mitigated', 'accepted_risk', 'needs_investigation')),
    rationale       TEXT NOT NULL CHECK (length(trim(rationale)) >= 10),
    evidence        TEXT NOT NULL DEFAULT '',
    owner           TEXT NOT NULL DEFAULT '',
    expires_on      TEXT,                       -- YYYY-MM-DD
    duplicate_of    TEXT REFERENCES finding (id) ON DELETE CASCADE,
    decided_at      TEXT NOT NULL,
    -- What was true when the decision was made, so later change can be noticed.
    at_scan_id      TEXT NOT NULL DEFAULT '',
    at_snapshot     TEXT NOT NULL DEFAULT '',
    at_tool_version TEXT NOT NULL DEFAULT '',
    at_severity     TEXT NOT NULL DEFAULT '',
    at_file_digest  TEXT NOT NULL DEFAULT '',
    at_state        TEXT NOT NULL DEFAULT '',
    CHECK (state NOT IN ('false_positive', 'mitigated') OR length(trim(evidence)) >= 10),
    CHECK (state <> 'accepted_risk' OR (length(trim(owner)) > 0 AND expires_on IS NOT NULL)),
    CHECK ((state = 'duplicate') = (duplicate_of IS NOT NULL)),
    CHECK (duplicate_of IS NULL OR duplicate_of <> finding_id)
) STRICT;

CREATE INDEX finding_review_project ON finding_review (project_id, state);

-- Every decision ever made, including re-opening. Rows are only ever added.
CREATE TABLE finding_review_history (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id   TEXT NOT NULL REFERENCES finding (id) ON DELETE CASCADE,
    at           TEXT NOT NULL,
    state        TEXT NOT NULL,
    rationale    TEXT NOT NULL DEFAULT '',
    evidence     TEXT NOT NULL DEFAULT '',
    owner        TEXT NOT NULL DEFAULT '',
    expires_on   TEXT,
    duplicate_of TEXT,
    cause        TEXT NOT NULL DEFAULT ''   -- 'decided', 'reopened', 'carried over'
) STRICT;

-- An explanation written by the optional local model. Stored apart from the decision:
-- it is reading material, never a verdict.
CREATE TABLE finding_explanation (
    finding_id     TEXT PRIMARY KEY REFERENCES finding (id) ON DELETE CASCADE,
    summary        TEXT NOT NULL,
    checks         TEXT NOT NULL DEFAULT '[]',   -- JSON list of things a person could check
    model          TEXT NOT NULL,
    model_digest   TEXT NOT NULL,
    prompt_version TEXT NOT NULL,
    created_at     TEXT NOT NULL
) STRICT;
