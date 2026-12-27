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

## How-to-fix notes

`remediation/weaknesses.json` holds short notes shown beside a scanner finding: why the
weakness matters, how to fix it, a small before-and-after example and how to check the fix.
They are matched to a finding by its weakness number (CWE) or its kind. Same licence,
**CC BY-SA 4.0**. They are general advice; they do not know your code.
