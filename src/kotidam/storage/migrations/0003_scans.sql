-- M3: source folders, scans, findings and the dependency inventory.

CREATE TABLE project_source (
    project_id TEXT PRIMARY KEY REFERENCES project (id) ON DELETE CASCADE,
    path       TEXT NOT NULL,
    set_at     TEXT NOT NULL
) STRICT;

-- One run of a scanner, or one imported result file. A scan that did not finish
-- properly is recorded as such; it is never shown as a clean result.
CREATE TABLE scan (
    id               TEXT PRIMARY KEY,
    project_id       TEXT NOT NULL REFERENCES project (id) ON DELETE CASCADE,
    kind             TEXT NOT NULL CHECK (kind IN ('run', 'import')),
    tool             TEXT NOT NULL,
    tool_version     TEXT NOT NULL DEFAULT '',
    format           TEXT NOT NULL DEFAULT '',
    status           TEXT NOT NULL CHECK (status IN
                         ('running', 'success', 'partial', 'failed', 'cancelled')),
    detail           TEXT NOT NULL DEFAULT '',
    cautions         TEXT NOT NULL DEFAULT '[]',   -- JSON list of limitations to show
    snapshot_digest  TEXT NOT NULL DEFAULT '',     -- what exactly was scanned (runs only)
    scope            TEXT NOT NULL DEFAULT '{}',   -- JSON: files, bytes, what was left out
    data_version     TEXT NOT NULL DEFAULT '',     -- rule pack or database version and date
    source_digest    TEXT NOT NULL DEFAULT '',     -- SHA-256 of an imported file
    findings_count   INTEGER NOT NULL DEFAULT 0,
    components_count INTEGER NOT NULL DEFAULT 0,
    started_at       TEXT NOT NULL,
    finished_at      TEXT
) STRICT;

CREATE INDEX scan_project ON scan (project_id, started_at);

CREATE TABLE finding (
    id              TEXT PRIMARY KEY,
    project_id      TEXT NOT NULL REFERENCES project (id) ON DELETE CASCADE,
    fingerprint     TEXT NOT NULL,
    tool            TEXT NOT NULL,
    rule_id         TEXT NOT NULL,
    kind            TEXT NOT NULL CHECK (kind IN ('code', 'secret', 'dependency')),
    title           TEXT NOT NULL,
    message         TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN
                        ('critical', 'high', 'medium', 'low', 'info', 'unknown')),
    cwe             TEXT NOT NULL DEFAULT '',
    cve             TEXT NOT NULL DEFAULT '',
    path            TEXT NOT NULL DEFAULT '',
    line            INTEGER,
    package         TEXT NOT NULL DEFAULT '',
    package_version TEXT NOT NULL DEFAULT '',
    fixed_version   TEXT NOT NULL DEFAULT '',
    state           TEXT NOT NULL DEFAULT 'present' CHECK (state IN ('present', 'not_seen')),
    first_scan_id   TEXT NOT NULL REFERENCES scan (id) ON DELETE CASCADE,
    last_scan_id    TEXT NOT NULL REFERENCES scan (id) ON DELETE CASCADE,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    UNIQUE (project_id, fingerprint)
) STRICT;

CREATE TABLE finding_requirement (
    finding_id     TEXT NOT NULL REFERENCES finding (id) ON DELETE CASCADE,
    requirement_id TEXT NOT NULL REFERENCES requirement (id),
    PRIMARY KEY (finding_id, requirement_id)
) STRICT;

-- The inventory of third-party parts, kept apart from vulnerabilities.
CREATE TABLE component (
    scan_id  TEXT NOT NULL REFERENCES scan (id) ON DELETE CASCADE,
    name     TEXT NOT NULL,
    version  TEXT NOT NULL DEFAULT '',
    type     TEXT NOT NULL DEFAULT '',
    purl     TEXT NOT NULL DEFAULT '',
    licences TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE INDEX component_scan ON component (scan_id);
