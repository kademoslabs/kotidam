# Guidance packs

Plain-language explanations of selected requirements, written by the Kotidam
project. Each pack is one JSON file that Kotidam installs on first start.

- The standard's own wording is never changed. Guidance is shown beside it.
- Guidance is licensed **CC BY-SA 4.0**, like the standards it derives from
  (see `LICENSES/CC-BY-SA-4.0.txt`).
- A pack states its source and licence, is checked on import, and can be
  removed with `kotidam pack remove <id>`.

`kotidam-starter.json` covers 28 widely applicable requirements. Corrections
are welcome; every entry must stay faithful to the requirement it explains.

## Lessons

`lessons/` holds one YAML file per lesson or exercise, shown under **Learn** and by
`kotidam learn`. Same licence, **CC BY-SA 4.0**. Each file has plain-language sections,
patterns with an "avoid" and a "prefer" example in both Python and TypeScript, questions for
code review, the requirements it rests on, and quiz questions that each explain their answer.

Rules for a lesson, all checked by `tests/test_lessons.py`:

- The file is named after its `id`, and unknown fields are an error.
- Every requirement it cites exists in the pinned standards. The standard's text is quoted by
  Kotidam when the lesson is shown; do not restate it in the lesson.
- Examples are invented. No web addresses, and nothing shaped like a real key or password.
- Python examples must parse. TypeScript examples must be accepted by Node.js.
- Quote a list item that contains a colon followed by a space, or YAML reads it as a mapping.

Corrections are very welcome: the lessons have had one author and no second reviewer yet.

## How-to-fix notes

`remediation/weaknesses.json` holds short notes shown beside a scanner finding: why the
weakness matters, how to fix it, a small before-and-after example and how to check the fix.
They are matched to a finding by its weakness number (CWE) or its kind. Same licence,
**CC BY-SA 4.0**. They are general advice; they do not know your code.
