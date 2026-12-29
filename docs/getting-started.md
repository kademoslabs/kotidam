# Getting started

Kotidam runs on your own computer. It needs no account and makes no connection to the internet while it runs.

## Install

With Python 3.12 or newer:

```bash
pip install kotidam
kotidam start
```

Without Python, download the self-contained package for your system, unpack it, and run `kotidam start` from its folder.

The [install guide](install.md) has every route: `pipx`, the packages for Linux, macOS and Windows, a computer with no internet, and running from source. To update later, see [Updating](upgrading.md).

Works on Linux (including WSL2), macOS and Windows. Running scanners is Linux-only; on macOS and Windows, import their results instead. On Windows, keep Kotidam's data in its default place inside your user folder.

The commands on this page are written as `kotidam ...`. From a self-contained package, run them in its folder as `./kotidam ...` (Windows: `.\kotidam.cmd ...`). From a source checkout, put `uv run` in front.

## First use

`kotidam start` prints a link and opens it in your browser. The link works once and only for five minutes; it is how Kotidam knows the browser belongs to you.

- **Look at a sample project** creates an invented example you can explore and delete.
- **Start a new project** asks about your application: what it is, how people sign in, what data it holds and whether it uses AI. Answer **Not sure** whenever you are not sure. Kotidam will not hide requirements because of an uncertain answer; it marks them "to be decided".

### Finding your way around

The bar at the top has three places: **Projects**, **Learn** and **Help**. At the top right, **Light** and **Dark** choose the colours; until you choose, Kotidam follows your computer's setting. Your choice is remembered in that browser.

A project has five pages, linked under its name:

| Page | What it is for |
|---|---|
| **Overview** | One next step, and where the project stands in four stages. "Numbers, export and delete" is folded away at the bottom |
| **Requirements** | The security requirements that fit your application |
| **Design and threats** | A drawing of how the application fits together, and what could go wrong |
| **Checks on your code** | What security scanners report, and your decisions about it |
| **Review** | Whether anything in the record stands in the way of a release, and one file that holds the whole record |

You can do the stages in any order. From a terminal, `kotidam next "My project"` shows the same four stages.

### Requirements

On the **Requirements** page:

- **Apply / To be decided / Do not apply.** Every exclusion shows its reason. You can overrule any decision; excluding a requirement needs a short written reason.
- **Met / Not met / Not assessed.** Marking a requirement as met needs a pointer to evidence, such as a test name or a document.
- **Your next step.** Kotidam always suggests exactly one thing to do next.
- Open a requirement to read it in plain language. Where a lesson covers the subject, a link to it is shown.

The numbers are a working record. They are not a certificate or a statement of compliance.

### Design and threats

The **Design and threats** page lets you draw how the application fits together. Start from the closest of three examples, or from an empty page.

- **Parts** are people, services, data stores, outside services and AI models. **Data flows** are arrows between them. A **trust boundary** groups parts that trust each other, for example "our systems" or "the internet".
- Select a part or an arrow to answer a few questions about it: is it encrypted, does it carry sensitive data, and so on. **Not sure yet** is always allowed; Kotidam then assumes the cautious answer and lists what the diagram does not say.
- **Undo** and **Redo** (or Ctrl+Z and Ctrl+Shift+Z) step through your changes. **Tidy up** arranges the parts automatically, one band per trust boundary. If you try to leave with unsaved changes, Kotidam asks first.
- **Save diagram** updates **What could go wrong**: a list suggested by fixed rules. For each item decide whether you will reduce the risk, accept it, or whether it does not apply, and write why. Reducing or accepting a risk also needs an owner and how likely and how bad it would be.
- Link the requirements that deal with a threat and say how you will check them. Where Kotidam has plain-language help for a requirement, it is shown beside it.
- If you later change the diagram, decisions that depended on the changed part are marked **Needs another look**. Nothing stays approved by accident.
- **Save a snapshot** keeps a fixed copy so you can compare later. The summary downloads as Markdown; the design file downloads as JSON and can be opened in another project.

If the optional AI assistant is on, **Ask for more ideas** asks the local model for further threats. They arrive labelled as unchecked AI suggestions; you decide about them like any other.

### Checks on your code

The **Checks on your code** page collects what security scanners say about your code.

**Bring in results you already have.** Choose **Import a results file** and pick a SARIF 2.1.0 or CycloneDX JSON file from any scanner, up to 20 MB. No scanner needs to be installed, and this works on every system. Kotidam keeps the findings, not the file, and removes anything that looks like a secret.

**Or let Kotidam run a scanner (Linux and WSL2).**

1. Type the full path of the folder that holds the code and choose **Save folder**. Kotidam never changes this folder. For each scan it makes a private copy, leaving out links, version history, installed dependencies and files over 5 MB, and deletes the copy afterwards.
2. Choose **Run** beside a check. Four are built in:

| Check | Scanner you need installed | Notes |
|---|---|---|
| Secrets left in files | Gitleaks | Files as they are now, not the version history |
| Common coding mistakes | Semgrep (pip or pipx install) | Kotidam's own four Python rules only |
| List of third-party parts | Trivy | Needs no database |
| Known vulnerabilities in third-party parts | Trivy and its database | Get the database yourself with `trivy fs --download-db-only` |

Kotidam does not install scanners or download their data. The scanner runs in a sandbox: it can read the copy and nothing else of yours, and it has no network. It is not shown its own settings or ignore files from your project (such as `.semgrepignore`, `trivy.yaml` or `.gitleaksignore`), and comments such as `# nosemgrep` do not hide a result, so the project being checked cannot switch a check off. Set things aside in Kotidam instead, with a reason. If your system does not allow this sandbox, the page says why and you can still import results.

**Reading the results.**

- Every scan shows how it ended. **Finished** is a result. **Incomplete**, **Failed**, **Cancelled** and **Out of date** are not, and say so. Open **Limits of this scan** to see what was not covered.
- A scan with no findings is not proof that the code is secure. It means that scanner, with those rules, found nothing in what it looked at.
- Open a finding to see where it is, then choose **Look into this finding**. Where Kotidam knows a requirement that is probably related, choose **Link**. A link is a pointer for you; it never marks a requirement as met or not met.
- **Third-party parts** is a list of what the project uses, kept apart from the list of problems.
- Download everything as JSON, or the current findings as SARIF.

**Deciding what to do about a finding.**

**Look into this finding** shows what you need to decide:

- **The code.** A few lines around the reported line, read from your source folder at that moment. Kotidam does not keep them. Anything that looks like a secret is hidden, and for a finding that is itself a secret no code is shown. If you have not saved a source folder, or the file is not in it, the page says so.
- **How to fix this kind of problem.** A short note with steps, a before-and-after example and a way to check the fix. It is general advice, not written for your code.
- **What the scanner saw.** Each scan that reported it, and the limits of the latest scan. The severity is the scanner's general rating; how much it matters in your application is for you to judge.

Then record your decision. Every decision needs a reason.

| Decision | Also needs | What Kotidam does afterwards |
|---|---|---|
| Needs investigation | | Keeps it in the to-do list |
| Confirmed | | Keeps it in the to-do list until you record a fix |
| Fixed | What you checked | Counts the fix as confirmed only when a later scan *it ran itself* no longer reports the finding. If a later scan still reports it, it tells you |
| False alarm | What you checked | Asks you to look again if the file changes, the scanner rates it higher, or it comes back after going away |
| Risk accepted for now | Who accepts it, and an end date at most a year away | Lists it as accepted, never as fixed, and asks you to look again on that date or if the file changes |
| Duplicate | Which other finding it is the same as | Keeps both. You can copy your earlier decision to the other one, and undo this later |

Kotidam never decides for you and never merges two findings by itself. If a line moves, the finding shows up as a new one and the page suggests which earlier finding it may be. **Withdraw decision** returns a finding to "not decided"; earlier decisions stay in its history.

If you have switched on the AI assistant, **Ask the local model to explain this finding** adds a short explanation and things to check. It is unchecked and can be wrong, it runs only on your computer, and it cannot change a decision.

From the command line:

```
kotidam scan findings "My project"
kotidam scan decide "My project" 3f9a1c2e --as false_positive \
    --why "The value is a fixed table name." --checked "Read app.py lines 28 to 35."
kotidam scan decide "My project" 7b20d4aa --as accepted_risk \
    --why "Fix is planned with the sign-in rework." --owner Ana --until 2027-03-01
kotidam scan reopen "My project" 3f9a1c2e
```

### Learn

**Learn** holds six short lessons and two exercises. They are part of Kotidam: they work offline and need no AI.

| Lesson | About |
|---|---|
| Knowing who is signing in | Storing passwords, slowing down guessing, sessions |
| Deciding what each person may do | Checking every request on the server; whose data is it? |
| Keeping outside text from becoming instructions | Injection into queries, commands and pages |
| Keeping passwords and keys out of the code | Where secrets live, and what to do after a leak |
| Looking after the code you did not write | Lock files, updates, announced weaknesses |
| Drawing the line around an AI model | What goes into a prompt, untrusted replies, limited abilities |

Each lesson shows what goes wrong and what to do, patterns in **Python and TypeScript** ("avoid" beside "prefer"), questions to ask when reviewing code, the OWASP requirements it rests on, and a few questions to check your understanding. Other programming languages are not covered yet.

The two exercises use an invented application: find the threats in a small design, and decide what to do about three scanner findings.

- Your latest score for each lesson is kept on this computer so that you can see what you have done. It is not sent anywhere, not compared with anyone and not exported. **Forget my results** on the Learn page erases it.
- A project's overview suggests lessons when there is a reason, and says what the reason is: an open finding on the subject, a threat awaiting a decision, a requirement recorded as not met, or the use of AI. Kotidam does not read your code to choose a lesson.
- The lessons are general teaching material written by the Kotidam project. They do not know your code, and they have not yet been reviewed by a second security specialist.

From the terminal:

```
kotidam learn
kotidam learn show input-handling --language typescript
kotidam learn for "My project"
```

There is no AI tutor. One was built and tested, and it did not meet the bar for release; see [ADR-020](adr/ADR-020-lessons-recommendations-and-tutor.md).

### Review

**Review** checks the project's record against a fixed set of rules and gives one of three answers:

- **Nothing in this record blocks a release.**
- **Something blocks a release**, for example a serious finding with no settled decision, or an accepted risk past its end date.
- **Kotidam cannot say yet**, because something is undecided, has not been scanned, or is out of date. Missing information is never treated as a pass.

Each item that needs attention is listed with what to do about it. Nothing an AI model wrote is read.

**Download the record** saves one file with the project's scope, the standards used, every decision with its reason and date, the scans, the findings and everything still open, with a checksum so that damage can be detected. A readable Markdown copy is also offered.

The same check runs in a terminal and in a build pipeline; see [Using the release check](ci.md). It checks what you recorded. It does not prove the code is secure and is not a statement of compliance.

### Help

**Help** explains, offline, what stays private, where Kotidam is open right now (with a button to end the other sessions), how the optional AI assistant works, answers to common questions, how to take your data out or delete it, and how to use Kotidam from the keyboard. The same answers are in the [FAQ](faq.md) and the [privacy notes](privacy.md).

If you open a new browser tab, or you are signed out after 30 minutes without activity, run `kotidam open` for a new link.

## Everyday commands

For example `kotidam doctor`.

| Command | What it does |
|---|---|
| `kotidam start` | Start Kotidam and open the browser. `--port 8788` uses another port; `--no-browser` only prints the link |
| `kotidam open` | A new sign-in link for the running server |
| `kotidam stop` | Stop the server from another terminal (or press `Ctrl+C` where it runs) |
| `kotidam doctor` | Check the installation and say how to fix what is wrong. The report stays on your computer |
| `kotidam feedback` | Say where to send feedback and what is safe to include. Sends nothing |
| `kotidam projects` | List projects |
| `kotidam next "My project"` | Where a project stands and what to do next |
| `kotidam learn` / `learn show ID` / `learn for "My project"` | List lessons, print one, or list those that fit a project |
| `kotidam gate "My project"` | The release check. Exit code 0 passes, 1 blocked, 3 cannot say yet. See [Using the release check](ci.md) |
| `kotidam evidence export "My project" -o record.json` / `evidence verify FILE` | Write the assurance record, or check one |
| `kotidam export "My project" -o requirements.md` | Export as Markdown; add `--format json` for a file Kotidam can import again |
| `kotidam import requirements.json` | Create a project from an exported JSON file |
| `kotidam backup` | Save a copy of all your data |
| `kotidam restore FILE` | Replace your data with a backup. The data being replaced is kept beside it. The AI assistant stays off until you switch it on again |
| `kotidam pack list` / `import FILE` / `remove ID` | Manage plain-language guidance packs |
| `kotidam uninstall` | Delete all Kotidam data from this computer. Files in the data folder that are not Kotidam's are left alone |

Designs can also be handled from the terminal:

```
kotidam design list "My project"
kotidam design export "My project" "Main" --format markdown -o design.md
kotidam design import "My project" design.json
```

Checks can be run from the terminal too:

```
kotidam scan tools
kotidam scan folder "My project" /full/path/to/code
kotidam scan run "My project"
kotidam scan import "My project" results.sarif
kotidam scan findings "My project"
kotidam scan export "My project" --format sarif -o findings.sarif
```

`scan run` ends with exit code 1 if any scan did not finish. Findings do not change the exit code.

## Where your data lives

In one folder that only your user account can read:

| System | Folder |
|---|---|
| Linux | `~/.local/share/kotidam` |
| macOS | `~/Library/Application Support/kotidam` |
| Windows | `%LOCALAPPDATA%\kotidam` |

Set `KOTIDAM_HOME` or pass `--home` to use another folder. Kotidam refuses to start if other users of the computer can read the folder.

Backups and exports contain your project details. Keep them somewhere private.

## The optional AI assistant

Kotidam works fully without AI: the **Search** box finds requirements by keyword.

If you already run [Ollama](https://ollama.com) on this computer, a local model can add a short explanation to search results:

```bash
ollama list                        # models you have installed
kotidam ai enable --model NAME     # a name from that list
kotidam ai status                  # is it on, which model file, how it has been doing
kotidam ai check                   # test the model again
kotidam ai report                  # how your model did, safe to share with the project
kotidam ai disable                 # switch it off again
```

Switching it on takes a minute or two, because Kotidam first tests the model:

- It puts nine questions to the model: some the material answers, some it does not, and some with an instruction hidden in them.
- If the model does badly, it is not switched on, and you are told why. To use it anyway, add `--accept-failed-check`. Kotidam records that and says so wherever the assistant is described.
- A failure stands for that model file. Running the test again until it passes does not change it.
- Afterwards Kotidam uses only that exact model file. If Ollama updates the model, the assistant stops until you run `kotidam ai enable` again.

What to expect:

- Kotidam only talks to a model running on this computer. Cloud models are refused. Kotidam never downloads a model.
- The model sees your question and up to six requirements. Things that look like passwords, keys or email addresses are removed first.
- An answer is shown only if it cites requirements the search actually found. Otherwise it is discarded and you see the search results.
- If your question, a finding or a design contains text that reads like an instruction to an AI model, nothing is sent and you are told so. Search still works.
- The model cannot change anything in your project. It can still be wrong; the quoted requirement is the authority.

## Removing Kotidam

```bash
kotidam uninstall     # deletes your data after asking you to confirm
```

Then delete the `kotidam` folder you cloned. Nothing else was installed.

## If something goes wrong

Run `kotidam doctor`. Each problem is listed with a suggested fix. If that does not help, open an issue; please do not include project names, exports or anything confidential.
