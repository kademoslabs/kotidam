-- Kotidam schema, version 1.
-- Every project-scoped table carries project_id and is deleted with its project.

CREATE TABLE standard (
    id          TEXT PRIMARY KEY,           -- "asvs:5.0.0"
    name        TEXT NOT NULL,
    short_name  TEXT NOT NULL,              -- "asvs"
    version     TEXT NOT NULL,
    licence     TEXT NOT NULL,
    source      TEXT NOT NULL,
    tag         TEXT NOT NULL,
    digest      TEXT NOT NULL,              -- SHA-256 over the pinned files' digests
    imported_at TEXT NOT NULL,
    UNIQUE (short_name, version)
) STRICT;

CREATE TABLE requirement (
    id           TEXT PRIMARY KEY,          -- "asvs:5.0.0:V1.2.5"
    standard_id  TEXT NOT NULL REFERENCES standard (id),
    local_id     TEXT NOT NULL,
    chapter_id   TEXT NOT NULL,
    chapter_name TEXT NOT NULL,
    section_id   TEXT NOT NULL,
    section_name TEXT NOT NULL,
    level        INTEGER CHECK (level IN (1, 2, 3)),
    text         TEXT NOT NULL,             -- exactly as published upstream
    removed      INTEGER NOT NULL DEFAULT 0 CHECK (removed IN (0, 1)),
    position     INTEGER NOT NULL
) STRICT;

CREATE INDEX requirement_by_section ON requirement (standard_id, section_id);

CREATE VIRTUAL TABLE requirement_search USING fts5 (
    requirement_id UNINDEXED,
    section,
    body,
    tokenize = 'porter unicode61'
);

-- Plain-language guidance is Kotidam's own content, kept apart from the standard's text.
CREATE TABLE guidance_pack (
    id          TEXT PRIMARY KEY,
    version     TEXT NOT NULL,
    title       TEXT NOT NULL,
    licence     TEXT NOT NULL,
    source      TEXT NOT NULL,
    digest      TEXT NOT NULL,
    imported_at TEXT NOT NULL
) STRICT;

CREATE TABLE guidance (
    pack_id        TEXT NOT NULL REFERENCES guidance_pack (id) ON DELETE CASCADE,
    requirement_id TEXT NOT NULL REFERENCES requirement (id),
    summary        TEXT NOT NULL,
    why            TEXT NOT NULL,
    how            TEXT NOT NULL,
    PRIMARY KEY (pack_id, requirement_id)
) STRICT;

CREATE TABLE project (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    profile         TEXT NOT NULL,          -- questionnaire answers as JSON
    target_level    INTEGER NOT NULL CHECK (target_level IN (1, 2, 3)),
    suggested_level INTEGER NOT NULL CHECK (suggested_level IN (1, 2, 3)),
    level_rationale TEXT NOT NULL,
    is_sample       INTEGER NOT NULL DEFAULT 0 CHECK (is_sample IN (0, 1)),
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
) STRICT;

CREATE TABLE project_standard (
    project_id  TEXT NOT NULL REFERENCES project (id) ON DELETE CASCADE,
    standard_id TEXT NOT NULL REFERENCES standard (id),
    PRIMARY KEY (project_id, standard_id)
) STRICT;

-- "Does this requirement apply to this project?" Separate from verification.
CREATE TABLE applicability_decision (
    project_id     TEXT NOT NULL REFERENCES project (id) ON DELETE CASCADE,
    requirement_id TEXT NOT NULL REFERENCES requirement (id),
    applicability  TEXT NOT NULL CHECK (applicability IN ('applicable', 'not_applicable', 'unknown')),
    rationale      TEXT NOT NULL,
    decided_by     TEXT NOT NULL CHECK (decided_by IN ('rule', 'user')),
    rule_id        TEXT,
    decided_at     TEXT NOT NULL,
    PRIMARY KEY (project_id, requirement_id),
    CHECK (applicability <> 'not_applicable' OR length(trim(rationale)) >= 10)
) STRICT;

-- "Have we shown that it is met?" Absence of a row means not assessed.
CREATE TABLE verification (
    project_id     TEXT NOT NULL REFERENCES project (id) ON DELETE CASCADE,
    requirement_id TEXT NOT NULL REFERENCES requirement (id),
    status         TEXT NOT NULL CHECK (status IN ('not_assessed', 'pass', 'fail', 'stale')),
    method         TEXT CHECK (method IN ('automated_test', 'manual_review', 'design_evidence')),
    evidence       TEXT NOT NULL DEFAULT '',
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (project_id, requirement_id),
    CHECK (status = 'not_assessed' OR (method IS NOT NULL AND length(trim(evidence)) > 0))
) STRICT;

CREATE TABLE audit_event (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    at         TEXT NOT NULL,
    project_id TEXT,                        -- kept after the project is deleted
    actor      TEXT NOT NULL CHECK (actor IN ('user', 'system')),
    action     TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '{}'
) STRICT;

CREATE INDEX audit_event_by_project ON audit_event (project_id, id);

-- Local settings such as whether the optional AI assistant is switched on.
CREATE TABLE setting (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

-- One row per call to an AI model. Suggestions never live in decision tables.
CREATE TABLE model_run (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    at              TEXT NOT NULL,
    project_id      TEXT REFERENCES project (id) ON DELETE CASCADE,
    adapter         TEXT NOT NULL,
    model           TEXT NOT NULL,
    model_digest    TEXT NOT NULL,
    prompt_version  TEXT NOT NULL,
    retrieved       TEXT NOT NULL,          -- JSON list of requirement ids given as context
    outcome         TEXT NOT NULL CHECK (outcome IN ('accepted', 'abstained', 'rejected', 'error')),
    reject_reason   TEXT NOT NULL DEFAULT '',
    duration_ms     INTEGER NOT NULL
) STRICT;
