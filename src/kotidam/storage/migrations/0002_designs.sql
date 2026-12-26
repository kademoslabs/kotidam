-- Kotidam schema, version 2: designs (data-flow diagrams), threats and their review.

CREATE TABLE design (
    id         TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES project (id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    graph      TEXT NOT NULL,               -- the working diagram, canonical JSON
    digest     TEXT NOT NULL,               -- SHA-256 of the diagram's meaning (not its layout)
    source     TEXT NOT NULL DEFAULT '',    -- where it came from: template or imported file digest
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;

CREATE INDEX design_by_project ON design (project_id);

-- A saved, numbered, unchangeable copy of a diagram.
CREATE TABLE design_snapshot (
    design_id  TEXT NOT NULL REFERENCES design (id) ON DELETE CASCADE,
    number     INTEGER NOT NULL,
    graph      TEXT NOT NULL,
    digest     TEXT NOT NULL,
    note       TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    PRIMARY KEY (design_id, number)
) STRICT;

CREATE TABLE threat (
    id             TEXT PRIMARY KEY,
    project_id     TEXT NOT NULL REFERENCES project (id) ON DELETE CASCADE,
    design_id      TEXT NOT NULL REFERENCES design (id) ON DELETE CASCADE,
    key            TEXT NOT NULL,           -- rule id + target, so a suggestion is made once
    source         TEXT NOT NULL CHECK (source IN ('rule', 'ai', 'user')),
    rule_id        TEXT,
    category       TEXT NOT NULL CHECK (category IN (
                       'spoofing', 'tampering', 'repudiation', 'information_disclosure',
                       'denial_of_service', 'elevation_of_privilege')),
    title          TEXT NOT NULL,
    description    TEXT NOT NULL,
    target_kind    TEXT NOT NULL CHECK (target_kind IN ('element', 'flow')),
    target_id      TEXT NOT NULL,
    disposition    TEXT NOT NULL DEFAULT 'open'
                       CHECK (disposition IN ('open', 'mitigate', 'accept', 'not_relevant')),
    rationale      TEXT NOT NULL DEFAULT '',
    owner          TEXT NOT NULL DEFAULT '',
    likelihood     TEXT CHECK (likelihood IN ('low', 'medium', 'high')),
    impact         TEXT CHECK (impact IN ('low', 'medium', 'high')),
    context_digest TEXT NOT NULL,           -- fingerprint of the diagram around the target when reviewed
    stale          INTEGER NOT NULL DEFAULT 0 CHECK (stale IN (0, 1)),
    stale_reason   TEXT NOT NULL DEFAULT '',
    reviewed_at    TEXT,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    UNIQUE (design_id, key),
    -- A reviewed threat always says why; anything to be acted on or lived with has an owner.
    CHECK (disposition = 'open' OR length(trim(rationale)) >= 10),
    CHECK (disposition NOT IN ('mitigate', 'accept')
           OR (length(trim(owner)) > 0 AND likelihood IS NOT NULL AND impact IS NOT NULL))
) STRICT;

CREATE INDEX threat_by_design ON threat (design_id);

-- Which requirements mitigate a threat (many to many).
CREATE TABLE threat_requirement (
    threat_id      TEXT NOT NULL REFERENCES threat (id) ON DELETE CASCADE,
    requirement_id TEXT NOT NULL REFERENCES requirement (id),
    PRIMARY KEY (threat_id, requirement_id)
) STRICT;

-- How a mitigation will be checked, and what proof is expected.
CREATE TABLE verification_task (
    id                TEXT PRIMARY KEY,
    threat_id         TEXT NOT NULL REFERENCES threat (id) ON DELETE CASCADE,
    requirement_id    TEXT REFERENCES requirement (id),
    method            TEXT NOT NULL
                          CHECK (method IN ('automated_test', 'manual_review', 'evidence_collection')),
    description       TEXT NOT NULL CHECK (length(trim(description)) > 0),
    expected_evidence TEXT NOT NULL CHECK (length(trim(expected_evidence)) > 0),
    created_at        TEXT NOT NULL
) STRICT;
