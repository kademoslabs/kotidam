# Demonstration: one small application, start to finish

This is a five-minute demonstration of what Kotidam is for. It takes a small, deliberately insecure application from "which security requirements apply?" through threats, scanning and decisions to "can we release?".

The application is the Notes API in [`fixtures/demo-project`](../fixtures/demo-project/README.md): people sign in with a password, keep private notes, export them to a file, and can ask an AI model to summarise them. It has seven weaknesses planted in it on purpose.

## Run it

From a copy of the repository ([development setup](development-setup.md)):

```bash
uv run python scripts/demo.py
```

The demonstration:

- makes a new, separate data folder, so your own Kotidam data is never touched
- connects to nothing
- prints every command it runs, so you can repeat any of them by hand
- ends by telling you how to open the result in your browser

It takes a few seconds and works the same on Linux, macOS and Windows.

## What you will see

| Step | What happens | What it shows |
|---|---|---|
| 1. Plan | The questionnaire is answered for the Notes API | Of 420 requirements, 256 apply and 164 are set aside, with one next step |
| 2. Design | A starter drawing of a service that uses an AI model | 20 threats to think about; two are decided, each with a reason |
| 3. Check | Results from Semgrep, Gitleaks and Trivy are read in | 17 findings from three tools in one list, most serious first |
| 4. Review | The release check runs | **Blocked** (exit code 1): nine serious findings have no decision |
| 5. Fix | Four findings get a decision: two confirmed, one risk accepted until a date by a named person, one false alarm | Every decision needs a reason; a false alarm needs a note of what was checked |
| 6. Review again | The check runs again, and the project's state is written to a checksummed file | **Still blocked**, and the exported file gives the same answer |

The release stays blocked at the end, and that is the point of the demonstration. Confirming that a problem is real does not make it go away, and saying "fixed" is not enough either: Kotidam counts a fix as confirmed only when a later scan of newer code stops reporting the problem.

## With real scanners (Linux)

By default the scanner results are read from files recorded earlier on this same code ([`tests/data/scans`](../tests/data/scans/README.md)), so everyone sees the same thing. On Linux, with scanners installed, Kotidam can run them itself in its sandbox:

```bash
uv run python scripts/demo.py --run-scanners
```

This version also fixes one problem for real. The database query in the copied code is changed to use a parameter, the code is scanned again, and the finding is recorded as fixed and confirmed. The serious findings without a settled decision go from nine to eight, and the release check notes that the other scanners now need to run again because the code has changed.

Which scanners run depends on what is installed; `kotidam scan tools` lists them. Kotidam never installs scanners or downloads their data.

## Look at the result in the browser

The last lines of the output give a command like this one:

```bash
kotidam --home "/tmp/kotidam-demo-abc123/kotidam-data" start
```

It opens the demonstration project in your browser, where you can see the drawing, the threats, the code beside each finding and the Review page. Delete the demonstration's folder when you are done.

## What the demonstration does not show

- **It is not proof that anything is secure.** The release check compares what was recorded with fixed rules. Kotidam itself has not been independently reviewed.
- **Two steps are done by the script where you would use the browser**: answering the questionnaire and choosing the drawing. Everything else is the same command line you would use.
- **The optional AI assistant is not used.** Nothing in this path needs a model.
- **256 requirements is still a long list.** Kotidam narrows the standards to what applies and always shows one next step; it does not make the work disappear.
