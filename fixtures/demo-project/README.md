# Demo project: Notes API (deliberately insecure)

A small fictional service where users keep private notes. It is written to contain a known set of security weaknesses so that Kotidam's requirements, threat modelling, scanning and triage features have something safe and predictable to work on.

**Do not run or deploy this code.**

| Property | Value |
|---|---|
| Type | REST API |
| Language | Python |
| Data | Personal notes (sensitive), user accounts |
| Users | Several users who must not see each other's notes |
| AI features | A "summarise my notes" endpoint that sends note text to a language model |

Each planted weakness is marked in the code with a comment of the form `FIXTURE:<id>` and is listed in `../manifest.json`.

`requirements.fixture.txt` lists outdated dependencies with publicly known vulnerabilities. It is not named `requirements.txt`, so that dependency tools do not treat it as part of Kotidam itself.
