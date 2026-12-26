## What this changes and why

<!-- One or two sentences. Link the issue, research record or ADR. -->

## Checklist

- [ ] Tests added or updated, including a negative test for any security-relevant behaviour
- [ ] `ruff`, `mypy`, `python -m kotidam.controls` and `pytest` pass locally
- [ ] No new outbound network connection at runtime
- [ ] No real code, credentials, scan results or personal data; fixtures are synthetic
- [ ] New dependencies are listed in `docs/dependencies.md`
- [ ] Control matrix (`security/controls/`) and threat model updated if a control or trust boundary changed
- [ ] User-facing behaviour is documented
- [ ] AI-generated content has been reviewed by me and is declared in the commit trailer

## Security requirements touched

<!-- Fully qualified identifiers, for example asvs:5.0.0:V3.5.1 — or "none". -->
