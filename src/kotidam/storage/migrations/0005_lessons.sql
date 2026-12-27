-- M5: the result of each lesson quiz taken on this computer.
-- One row per lesson: the latest attempt replaces the earlier one. Results belong to the
-- installation, not to a project, and are never compared between people.
CREATE TABLE lesson_result (
    lesson_id    TEXT PRIMARY KEY,
    correct      INTEGER NOT NULL CHECK (correct >= 0),
    total        INTEGER NOT NULL CHECK (total > 0 AND correct <= total),
    completed_at TEXT NOT NULL
) STRICT;
