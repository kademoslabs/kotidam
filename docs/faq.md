# Frequently asked questions

The same answers are available offline under **Help** in Kotidam.

**Where do I start?**
Run `uv run kotidam start`, choose **Look at a sample project** to look around, or **Start a new project**. Then follow "Your next step" on the project's overview.

**I do not know the answer to one of the questions.**
Choose **Not sure**. Kotidam keeps the related requirements on a "to be decided" list instead of guessing.

**Do I need an account, a server or the internet?**
No. Kotidam runs on your computer and makes no connection to the internet while it runs. You need the internet once, to install it, and whenever you choose to update it.

**Do I need an AI model?**
No. Everything works without one, including the lessons. If you want the optional explanations, install [Ollama](https://ollama.com) and a model yourself, then run `uv run kotidam ai enable --model NAME`. Kotidam never downloads a model. Models are large: the one used in our tests, `gemma4:e2b`, is a download of about 4.6 GB.

**Is there an AI tutor for the lessons?**
No. One was built and tested. On one of 34 test questions it repeated a planted false statement as advice, so it was left out. See [ADR-020](adr/ADR-020-lessons-recommendations-and-tutor.md).

**Does a scan with no findings mean my code is secure?**
No. A scanner finds some kinds of problem and misses others. Each scan lists what it does not cover.

**Does Kotidam certify that my application complies with a standard?**
No. It keeps a working record of what applies, what you decided and what evidence you noted. It does not check your evidence.

**Which systems does it run on?**
Linux (including WSL2), macOS and Windows. Running scanners inside Kotidam works on Linux only; elsewhere, import their results as SARIF or CycloneDX files.

**Which programming languages do the lessons cover?**
Python and TypeScript. The explanations apply to any language; the examples do not yet.

**Is there an editor extension?**
Not yet. Lessons and the next step are available in any terminal (`kotidam learn`, `kotidam next`), and findings can be exported as SARIF, which editor tools for SARIF can open. See [ADR-022](adr/ADR-022-editor-integration-deferred.md).

**Can I choose light or dark colours?**
Yes, with the **Light** and **Dark** buttons at the top right. Kotidam asks extensions that recolour pages, such as Dark Reader, to leave its pages alone. If yours still changes them, please open an issue.

**The page says "Open Kotidam from your terminal".**
The page opens only through a one-time link, and signs you out after 30 minutes without use or when the program restarts. Run `uv run kotidam open` for a new link.

**Something is not working.**
Run `uv run kotidam doctor`. It checks the installation and suggests a fix for each problem. If that does not help, open an issue; please do not include project names, exports or anything confidential.

**How do I take my data out, or remove everything?**
See [Getting started](getting-started.md): `kotidam export`, `kotidam backup`, and `kotidam uninstall` followed by removing the program.
