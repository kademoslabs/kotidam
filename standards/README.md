# Pinned security standards

This directory holds unmodified copies of the standards Kotidam is built around. They are **not** covered by the project's Apache-2.0 licence.

| Standard | Version | Source | Licence |
|---|---|---|---|
| OWASP Application Security Verification Standard (ASVS) | 5.0.0 | <https://github.com/OWASP/ASVS>, tag `v5.0.0_release` | CC BY-SA 4.0 |
| OWASP Artificial Intelligence Security Verification Standard (AISVS) | 1.01 | <https://github.com/OWASP/AISVS>, tag `v1.01`, commit `3ae3af45c363467b8ad823ef79219236e67ca22f` | CC BY-SA 4.0 |

Copyright belongs to the OWASP Foundation and the respective contributors. The licence text is in [`LICENSES/CC-BY-SA-4.0.txt`](../LICENSES/CC-BY-SA-4.0.txt).

## Rules

- Files here are byte-for-byte copies of the upstream release. Do not edit them.
- `manifest.json` records the SHA-256 digest of every file. Kotidam refuses to read the directory if a file is missing, changed or unlisted.
- A new version of a standard is added beside the old one in its own folder. Old versions are never overwritten, so earlier assessments stay readable.
- The ASVS release tagged `latest` upstream is a development build. Only tagged stable releases are pinned here.

Kotidam is not affiliated with or endorsed by OWASP.
