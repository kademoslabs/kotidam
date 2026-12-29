# Using the release check

Kotidam can answer one question with a yes, a no, or an honest "cannot say": **does anything in this project's record stand in the way of a release?**

The check reads only what people recorded in Kotidam: decisions about requirements, threats and findings, and the scans that were run. It follows fixed rules. Nothing written by an AI model is read, and the check changes nothing.

It is a check of a record. It does not prove that code is secure, and it is not a statement of compliance with any standard.

## The three answers

| Answer | Exit code | Meaning |
|---|---|---|
| **Passes** | `0` | Nothing the policy blocks on, and nothing missing |
| **Blocked** | `1` | Something is known to be wrong |
| **Cannot say yet** | `3` | Something has not been decided or checked, or is out of date |
| (could not run) | `2` | A wrong project name, an unreadable policy, a damaged record |

"Cannot say yet" is kept apart from "blocked" on purpose. A project that has never been scanned has not failed anything, but it has not passed either. Both stop a pipeline; the difference tells you what to do next.

## Try it

```bash
kotidam gate "My project"
```

```
[FAIL] No serious finding is without a settled decision
       1 finding rated high or above has no settled decision.
         - high: SQL text is built from input (app.py:31)
[??  ] The latest scans are recent and match the code they looked at
       Scan again before relying on these.
         - semgrep: the code changed after this scan

Blocked. 1 check found something that blocks a release.
```

The same result is on the project's **Review** page. Add `--json` for a result a program can read.

## What is checked

| Check | Blocked when | Cannot say when |
|---|---|---|
| Requirements are placed | | Any requirement is still "to be decided" |
| Required requirements (named in the policy) | One is recorded as not met, or was excluded from the project | One has no evidence, or its evidence is out of date |
| Requirements not met | An applicable requirement is recorded as not met | |
| Evidence is current | | Evidence was marked out of date after the project changed |
| Threats are decided | | A threat has no decision, or its decision needs another look after a design change |
| The code has been scanned | | There is no scan at all |
| Scans finished | | The latest scan by a scanner failed, was cancelled or is incomplete |
| Scans are current | | The code changed after the scan, the scan is older than the policy allows or dated in the future, or it was imported and the policy does not accept imports |
| Serious findings | A finding at or above the chosen severity has no settled decision. Unknown severity counts as serious | |
| Accepted risks | An acceptance has passed its end date | |
| Fixes are confirmed | | A serious finding is marked fixed but a later scan has not yet confirmed it |
| Decisions are current | | The file changed, the finding came back, or the scanner now rates it higher |

A false alarm with recorded evidence, and a risk accepted by a named person until a date, do not block. An accepted risk is always listed, and is never described as fixed.

## The policy file

Without a policy file, the built-in rules apply. To change them:

```bash
kotidam gate --print-policy > kotidam-policy.yaml
kotidam gate "My project" --policy kotidam-policy.yaml
```

```yaml
format: kotidam-policy
schema_version: 1

findings:
  block_severity: high        # critical, high, medium, low or none
  allow_accepted_risk: true

requirements:
  required:                   # must be recorded as met, with evidence
    - asvs:5.0.0:V6.2.1
  block_not_met: true
  require_all_assessed: false

threats:
  require_design: false

scans:
  require: true
  max_age_days: 30
  accept_imported: true       # false: only scans Kotidam ran itself count (Linux)

record:
  max_age_days: 30            # how old an exported record may be

exceptions:
  - check: scans.current
    reason: The scanner licence is being renewed this week.
    owner: Ana
    expires: 2027-01-31
```

- Every setting is optional. A setting Kotidam does not know is refused, and so is a setting written twice, so a typing mistake or a second block further down cannot quietly weaken the policy.
- **How the check knows the code changed.** When you check a project (not a record), Kotidam reads the project's source folder and compares it with what each scan looked at. Any difference gives "cannot say yet" until you scan again. This works on Linux and macOS, for scans Kotidam ran itself. It reads every file, so allow for that on a large project.
- **Imported results.** A result file made elsewhere counts as a scan, and the check says for each one that Kotidam cannot tell which code it looked at, or when; its age is counted from the day of import. Set `scans.accept_imported: false` if only scans run by Kotidam should count.
- **A changed source folder.** If the project was pointed at a different folder, the check says so and when, for as long as the scans count as current. Findings from the earlier folder stop being reported, which is not the same as fixed.
- An **exception** switches one check off until a date. It needs a reason and an owner, the date may be at most a year away, and the result always shows it. After the date the check counts again.
- Excluding a requirement from a project does not get round a policy that requires it.
- The result includes a fingerprint of the policy, so you can tell which rules produced it.

Keep the policy file in your repository so that changes to it are reviewed like code.

## In a build pipeline

A build server usually has none of your Kotidam data, and should not need it. Use the **assurance record**: one file, exported from your workstation, that carries the facts the check needs.

1. On your workstation, after scanning and deciding:

   ```bash
   kotidam evidence export "My project" -o kotidam-assurance.json --force
   git add kotidam-assurance.json && git commit -m "chore: update assurance record"
   ```

2. In the pipeline:

   ```bash
   kotidam gate --record kotidam-assurance.json --policy kotidam-policy.yaml
   ```

This step reads two files and nothing else. It creates no data folder, starts no server and makes no network connection.

- The record carries a checksum. If the file was damaged, or edited without recomputing the checksum, the check refuses it (exit code 2). It also refuses a record with anything added outside what the checksum covers, with a name written twice, or whose readable part disagrees with the facts the check reads.
- Exit code 1 always means "blocked". Anything that stops the check from running, including an unexpected error, is exit code 2. Piping the output to a program that stops reading early (`| head -1`) does not change the exit code.
- A record older than `record.max_age_days` gives "cannot say yet": export it again.
- Rules that depend on dates are worked out on the day of the check. An acceptance that ran out after the export blocks.

**What the checksum does and does not show.** It shows the file was not changed by accident. It is not a signature: someone who can edit the file can also recompute the checksum, and if they change the facts and the readable part to agree, Kotidam does not catch it. The protection against a doctored record is the same as for any file in your repository: review of the change that adds it.

**What the pipeline cannot know.** It cannot tell whether the code changed after the record was written. Keep `record.max_age_days` short, and export the record as part of preparing a release.

### CircleCI

```yaml
jobs:
  security-record:
    docker:
      - image: cimg/python:3.13
    steps:
      - checkout
      - run:
          name: Check the Kotidam assurance record
          command: |
            pip install "kotidam==<version>"
            kotidam gate --record kotidam-assurance.json --policy kotidam-policy.yaml
```

### GitHub Actions

```yaml
jobs:
  security-record:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<commit>
      - uses: actions/setup-python@<commit>
        with:
          python-version: "3.13"
      - run: |
          pip install "kotidam==<version>"
          kotidam gate --record kotidam-assurance.json --policy kotidam-policy.yaml
```

### Any other system

```bash
kotidam gate --record kotidam-assurance.json --policy kotidam-policy.yaml
case $? in
  0) echo "ready" ;;
  1) echo "blocked"; exit 1 ;;
  3) echo "not enough information yet"; exit 1 ;;
  *) echo "the check could not run"; exit 1 ;;
esac
```

Replace `<version>` with the Kotidam version you have reviewed, and `<commit>` with a full commit identifier, so that the pipeline always runs the same code. These examples have been written from each system's documented format; the command they run is tested, the surrounding pipeline files are not.

### Checking in the pipeline from scratch

You can instead build the state in the pipeline: `kotidam import requirements.json`, `kotidam scan import results.sarif`, then `kotidam gate`. Decisions about findings do not travel this way, so every serious finding blocks. Use it when that is what you want.

## The assurance record

```bash
kotidam evidence export "My project" -o kotidam-assurance.json
kotidam evidence export "My project" --format markdown -o assurance.md
kotidam evidence verify kotidam-assurance.json
```

The record holds:

- what the application is and the level it aims for;
- the exact standards, with fingerprints of the files they were read from;
- every requirement with its decision, reason, who or what decided, and when; and its status, evidence and date;
- each design with its fingerprint and snapshots, and every threat with its decision, owner, risk and date;
- every scan with the scanner's version, what it covered and how it ended;
- every finding with its decision, reason, owner and end date;
- a summary of what is unresolved: open findings, accepted risks, undecided threats, requirements still to be decided, and every exclusion with its reason;
- the policy, and the result of the check.

What it does not hold: your source code, AI explanations, or the audit trail.

- Text that looks like a secret is removed from what people typed, and the record says how many pieces were removed. This is a safety net, not a guarantee: read a record before you share it.
- Names of owners are as typed. Kotidam has one local user and does not verify who anyone is.
- Counts in the record are counts. They are not a score, a maturity level or a measure of compliance.
