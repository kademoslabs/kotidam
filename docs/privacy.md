# What stays on your computer

Kotidam is built so that your project information does not leave your computer. This page says exactly what that covers and what it does not.

## While Kotidam runs

- **No account, no sign-up, no licence check.**
- **No connection to the internet.** Kotidam sends no usage data, loads no fonts or scripts from elsewhere, and does not check for updates. This is tested, including a run on a computer with no network at all.
- **Only this computer can open the page.** The program listens on the local address `127.0.0.1` and refuses to listen anywhere else. The page opens through a one-time link printed in your terminal.
- **One private folder holds everything**: projects, decisions, findings, backups and settings. Only your user account can read it. `kotidam doctor` shows where it is.
- **Your source code is not stored.** A scan works on a temporary private copy that is deleted afterwards. The lines shown beside a finding are read at that moment and not kept.
- **Scanners run with the network switched off** and cannot read your other files.
- **In the browser**, Kotidam keeps your session in the tab's memory until you sign out or close it, and remembers one word, `light` or `dark`, for the colour theme. It uses no cookies.

## The optional AI assistant

- Off unless you switch it on.
- It talks only to a model running on this computer through Ollama. Kotidam has no setting for an online AI service.
- Anything that looks like a secret or a personal detail is removed before text reaches the model.
- The model can explain and suggest. It cannot decide, change a record, read files or run anything.

## Lessons

- The lessons are files that come with Kotidam. Reading them contacts nothing.
- Your latest quiz score for each lesson is stored in the private folder, with no name. It is not exported or compared, and **Forget my results** erases it.
- Kotidam does not read your code to suggest a lesson.

## What does use the internet, and when

These happen only when *you* run them, outside Kotidam's normal running:

| Action | Who does it | What it contacts |
|---|---|---|
| Installing or updating Kotidam (`pip install`, or downloading a package) | You | The Python Package Index, or GitHub |
| Installing a scanner, or a scanner's vulnerability database | You, with that scanner's own tools | The scanner's publisher |
| Installing Ollama or downloading a model | You | Ollama's servers |

Kotidam never does any of these for you.

## Limits you should know

- Anyone who can use your user account on this computer can read the private folder. Kotidam does not encrypt it; use your system's disk encryption.
- Kotidam keeps a record of changes and of security events, such as sign-ins and refused requests, in the same private folder. It holds no codes, passwords or content. **Deleting a project does not delete its entries in this record**; deleting the data folder does (`kotidam uninstall`). The [security reference](security-reference.md) lists what is recorded.
- Exports, backups and assurance records are ordinary files. Once you save one, where it goes is up to you.
- An assurance record holds your decisions, reasons, file names from findings and the names of owners. Text that looks like a secret is removed from what was typed, but that is a safety net: read a record before sharing it or committing it to a repository other people can see.
- The release check in a build pipeline reads a record file. Kotidam sends nothing there; you put the file there.
- These protections have been tested by the project. They have not had an independent security review.
