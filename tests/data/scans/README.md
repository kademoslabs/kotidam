# Recorded scanner output

Real output of the scanners Kotidam supports, produced by Kotidam's own adapters inside its
sandbox on a copy of `fixtures/demo-project` (with `requirements.fixture.txt` copied to
`requirements.txt` so that Trivy recognises it). Used to test the readers without needing the
scanners installed.

| File | Tool and version |
|---|---|
| `gitleaks.sarif` | Gitleaks 8.30.1 (unused rule definitions removed to keep the file small) |
| `semgrep.sarif` | Semgrep 1.166.0 with `rules/semgrep` |
| `trivy-inventory.cdx.json` | Trivy 0.52.2, CycloneDX 1.5 (serial number and timestamp fixed) |
| `trivy-vulnerabilities.sarif` | Trivy 0.52.2 with its vulnerability database of 15 July 2026 |

The Trivy file contains short vulnerability descriptions from public advisory data.
The only "secret" involved is the documented fake value in the demo project, and Gitleaks
redacted it before writing its result.
