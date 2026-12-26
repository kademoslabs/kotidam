# Getting started

Kotidam runs on your own computer. It needs no account and makes no connection to the internet while it runs.

## Install

1. Install [uv](https://docs.astral.sh/uv/getting-started/installation/). It manages Python for you, so the Python already on your system does not matter.
2. Get Kotidam and start it:

```bash
git clone https://github.com/kademoslabs/kotidam.git
cd kotidam
uv sync
uv run kotidam start
```

`uv sync` downloads Kotidam's dependencies once. After that, nothing needs the internet.

Tested on Linux (including WSL2). macOS and Windows are expected to work but have not been verified yet.

## First use

`kotidam start` prints a link and opens it in your browser. The link works once and only for five minutes; it is how Kotidam knows the browser belongs to you.

- **Look at a sample project** creates an invented example you can explore and delete.
- **Start a new project** asks about your application: what it is, how people sign in, what data it holds and whether it uses AI. Answer **Not sure** whenever you are not sure. Kotidam will not hide requirements because of an uncertain answer; it marks them "to be decided".

You then get your requirements list:

- **Apply / To be decided / Do not apply.** Every exclusion shows its reason. You can overrule any decision; excluding a requirement needs a short written reason.
- **Met / Not met / Not assessed.** Marking a requirement as met needs a pointer to evidence, such as a test name or a document.
- **Your next step.** Kotidam always suggests exactly one thing to do next.

The numbers are a working record. They are not a certificate or a statement of compliance.

If you open a new browser tab, or you are signed out after 30 minutes without activity, run `uv run kotidam open` for a new link.

## Everyday commands

Run these from the `kotidam` folder with `uv run` in front, for example `uv run kotidam doctor`.

| Command | What it does |
|---|---|
| `kotidam start` | Start Kotidam and open the browser. `--port 8788` uses another port; `--no-browser` only prints the link |
| `kotidam open` | A new sign-in link for the running server |
| `kotidam stop` | Stop the server from another terminal (or press `Ctrl+C` where it runs) |
| `kotidam doctor` | Check the installation and say how to fix what is wrong. The report stays on your computer |
| `kotidam projects` | List projects |
| `kotidam export "My project" -o requirements.md` | Export as Markdown; add `--format json` for a file Kotidam can import again |
| `kotidam import requirements.json` | Create a project from an exported JSON file |
| `kotidam backup` | Save a copy of all your data |
| `kotidam restore FILE` | Replace your data with a backup. The data being replaced is kept beside it |
| `kotidam pack list` / `import FILE` / `remove ID` | Manage plain-language guidance packs |
| `kotidam uninstall` | Delete all Kotidam data from this computer |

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
ollama list                               # models you have installed
uv run kotidam ai enable --model NAME     # a name from that list
uv run kotidam ai disable                 # switch it off again
```

What to expect:

- Kotidam only talks to a model running on this computer. Cloud models are refused. Kotidam never downloads a model.
- The model sees your question and up to six requirements. Things that look like passwords, keys or email addresses are removed first.
- An answer is shown only if it cites requirements the search actually found. Otherwise it is discarded and you see the search results.
- The model cannot change anything in your project. It can still be wrong; the quoted requirement is the authority.

## Removing Kotidam

```bash
uv run kotidam uninstall     # deletes your data after asking you to confirm
```

Then delete the `kotidam` folder you cloned. Nothing else was installed.

## If something goes wrong

Run `uv run kotidam doctor`. Each problem is listed with a suggested fix. If that does not help, open an issue; please do not include project names, exports or anything confidential.
