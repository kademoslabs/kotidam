# Frequently asked questions

The same answers are available offline under **Help** in Kotidam.

**Where do I start?**
Run `kotidam start`, choose **Look at a sample project** to look around, or **Start a new project**. Then follow "Your next step" on the project's overview.

**I do not know the answer to one of the questions.**
Choose **Not sure**. Kotidam keeps the related requirements on a "to be decided" list instead of guessing.

**Do I need an account, a server or the internet?**
No. Kotidam runs on your computer and makes no connection to the internet while it runs. You need the internet once, to install it, and whenever you choose to update it.

**Do I need an AI model?**
No. Everything works without one, including the lessons. If you want the optional explanations, install [Ollama](https://ollama.com) and a model yourself, then run `kotidam ai enable --model NAME`. Kotidam never downloads a model. Models are large: several gigabytes.

**Which model should I use?**
We cannot recommend one yet. When you switch the assistant on, Kotidam first puts nine test questions to your model and tells you how it did. The one model we have tested ourselves, `gemma4:e2b`, failed that check once in eight runs: it followed an instruction hidden in a question. The [list of tested models](../security/ai-bom.cdx.json) records this. You can switch on a model that failed with `--accept-failed-check`; Kotidam records that you did and says so wherever the assistant is described.

**The assistant stopped and says my model was "updated or replaced". Why?**
Kotidam uses only the exact model file you approved. If Ollama updates the model, or another model is given the same name, Kotidam stops using it until you run `kotidam ai enable --model NAME` again, which checks the new file.

**Why was my question "not sent to the assistant"?**
It matched one of Kotidam's rules for text that tries to instruct an AI model, such as "ignore your previous instructions". Search still answers it. If this happens with an ordinary question, please [report it](https://github.com/kademoslabs/kotidam/issues).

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
The page opens only through a one-time link, and signs you out after 30 minutes without use or when the program restarts. Run `kotidam open` for a new link.

**Something is not working.**
Run `kotidam doctor`. It checks the installation and suggests a fix for each problem. If that does not help, open an issue; please do not include project names, exports or anything confidential.

**How do I know whether a project is ready for a release?**
Open its **Review** page, or run `kotidam gate "My project"`. The answer is one of three: nothing blocks, something blocks, or Kotidam cannot say yet because something is undecided, unscanned or out of date. It checks your record, not your code. See [Using the release check](ci.md).

**Can I use Kotidam in CI?**
Yes. Export the assurance record on your workstation, commit it, and run `kotidam gate --record FILE` in the pipeline. The pipeline needs none of your Kotidam data and makes no connection. See [Using the release check](ci.md).

**Can my team share one Kotidam?**
No. Kotidam is for one person on one computer and refuses to listen on a network. Teams can share a project's state as an assurance record in their repository. See [ADR-026](adr/ADR-026-local-only-deployment.md).

**Is Kotidam version 1.0?**
Yes, 1.0.0. That is a promise that your data, the commands and the files Kotidam writes stay compatible through the 1.x series. It is not a claim that Kotidam has been audited: nobody outside the project has reviewed its security yet, and no group of users has tried it. See [What works where](capabilities.md) and [ADR-031](adr/ADR-031-what-version-1-promises.md).

**How do I tell you what I think?**
Run `kotidam feedback` for the address and a line that is safe to paste, or [open the feedback form](https://github.com/kademoslabs/kotidam/issues/new/choose). Kotidam sends nothing by itself, so we only know what you tell us.

**How do I install it?**
`pip install kotidam`, or download the self-contained package for your system if you do not have Python. See the [install guide](install.md).

**macOS or Windows warns me about the downloaded package. Is that expected?**
Yes. The self-contained packages are not signed, because the project does not yet have signing identities. Check the download against `SHA256SUMS`, then follow the [install guide](install.md#self-contained-package). Installing with `pip` shows no such warning.

**How do I update, or install on a computer with no internet?**
See [Updating, going back and installing without internet](upgrading.md).

**How do I take my data out, or remove everything?**
See [Getting started](getting-started.md): `kotidam export`, `kotidam backup`, and `kotidam uninstall` followed by removing the program.
