// Help that works offline: what stays private, common questions, and how to leave.
import { api } from "/ui/api.js";
import { h, show } from "/ui/dom.js";
import { setNav, setTitle } from "/ui/shell.js";

const code = (text) => h("code", {}, text);

function usageLine(usage) {
  if (!usage.calls) return `The model has not been called in the last ${usage.days} days.`;
  const o = usage.outcomes;
  return `In the last ${usage.days} days the model was called ${usage.calls} times: ${o.accepted} replies shown, `
    + `${o.abstained} with nothing to say, ${o.rejected} discarded by Kotidam's checks, `
    + `${o.blocked} not sent because the text read like an instruction to the model, ${o.error} failed.`;
}

function question(title, ...body) {
  return h("details", {}, h("summary", {}, title), body.map((part) => h("p", {}, part)));
}

const clock = (seconds) => new Date(seconds * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

// Who is signed in to this copy of Kotidam right now, and a way to end the others.
function sessionsCard(data) {
  const others = data.sessions.filter((s) => !s.current).length;
  const status = h("p", { role: "status", class: "muted" });
  const card = h("div", { class: "card", id: "sessions" },
    h("p", {}, others
      ? `Kotidam is open in ${data.sessions.length} places on this computer.`
      : "Kotidam is open only here."),
    h("ul", {}, data.sessions.map((s) => h("li", {},
      `Opened at ${clock(s.started)}, last used at ${clock(s.last_used)}`,
      s.current ? h("b", {}, " (this tab)") : null))),
    others ? h("button", { type: "button", onclick: async () => {
      const result = await api.del("/api/sessions/others");
      card.replaceWith(sessionsCard(await api.get("/api/sessions")));
      document.querySelector("#sessions [role=status]").textContent = `Ended ${result.ended}.`;
    } }, "End the other sessions") : null,
    status,
    h("p", { class: "muted" }, `A session ends after ${data.idle_minutes} minutes without use, after ${data.longest_hours} hours in any case, and when Kotidam stops. At most ${data.limit} can be open at once; opening another ends the one used least recently.`));
  return card;
}

export async function helpPage(meta) {
  setNav("help");
  setTitle("Help");
  const sessions = await api.get("/api/sessions");
  show(
    h("h1", {}, "Help"),
    h("p", { class: "lead" }, "How Kotidam treats your information, answers to common questions, and how to take your data out or remove it."),

    h("h2", {}, "What stays private"),
    h("div", { class: "card" },
      h("ul", {},
        h("li", {}, "Everything you enter is kept in one folder on this computer. There is no account and no sign-up."),
        h("li", {}, "While it runs, Kotidam makes no connection to the internet. It sends no usage data and checks for no updates."),
        h("li", {}, "The page you are looking at is served by a program on this computer, to this computer only. Other computers on your network cannot open it."),
        h("li", {}, "Scanners run on a private copy of your code with the network switched off. Your own folder is never changed."),
        h("li", {}, "Kotidam never downloads scanners, vulnerability data or AI models by itself. It uses only what you have installed.")),
      h("p", { class: "muted" }, "Installing or updating Kotidam is different: that is done by you, with your package tool, and does use the internet.")),

    h("h2", {}, "The AI assistant"),
    h("div", { class: "card" },
      h("p", {}, h("b", {}, meta.ai.enabled ? "It is switched on. " : "It is switched off. "), meta.ai.detail),
      h("ul", {},
        h("li", {}, "It is optional. Every feature works without it, including the lessons."),
        h("li", {}, "When on, it talks only to a model running on this computer through Ollama. Nothing goes to an online service."),
        h("li", {}, "It can explain and suggest. It cannot decide anything, change a record or run anything."),
        h("li", {}, "What it writes is labelled as unchecked. A small local model can be wrong, and can sound sure when it is.")),
      meta.ai.usage ? h("p", {}, usageLine(meta.ai.usage)) : null,
      meta.ai.usage && meta.ai.usage.warning ? h("p", {}, h("b", {}, "Worth a look: "), meta.ai.usage.warning) : null,
      h("p", { class: "muted" }, "To switch it on, install a model in Ollama yourself (a download of several gigabytes), then run ",
        code("kotidam ai enable --model NAME"), " with the name ", code("ollama list"),
        " shows. Kotidam first puts a few test questions to the model and tells you if it did badly. After that it uses only that exact model file: if the model is updated or replaced, the assistant stops until you approve the new one. To switch it off: ",
        code("kotidam ai disable"), ".")),

    h("h2", {}, "Where Kotidam is open"),
    sessionsCard(sessions),

    h("h2", {}, "Common questions"),
    h("div", { class: "faq" },
      question("Where do I start?",
        "Open a project and follow “Your next step”. The overview shows four stages; you can do them in any order and come back later.",
        "If you only want to look around, open the sample project from the Projects page. It is filled in with invented answers and can be deleted."),
      question("I do not know the answer to a question. What should I choose?",
        "Choose “Not sure”. Kotidam then keeps the related requirements on a list for you to decide later, instead of guessing."),
      question("Does a scan with no findings mean my code is secure?",
        "No. A scanner finds some kinds of problem and misses others. Each scan lists what it does not cover. Treat findings as leads and an empty result as “nothing of the kinds this tool looks for”."),
      question("Does Kotidam say my application complies with a standard?",
        "No. It keeps a working record of what applies, what you decided and what evidence you noted. It is not a certificate and it does not verify your evidence."),
      question("How do I know whether a project is ready for a release?",
        "Open its Review page. It checks the record against a fixed set of rules and answers in one of three ways: nothing blocks, something blocks, or Kotidam cannot say yet because something is undecided, unchecked or out of date.",
        ["The same check runs in a terminal or a build pipeline with ", code("kotidam gate <project>"), ". It is a check of your record, not proof that the code is secure."]),
      question("Which scanners can I use?",
        "Kotidam can run Semgrep, Gitleaks and Trivy if you have installed them, on Linux. On macOS and Windows, and for any other scanner, import its results as a SARIF or CycloneDX file.",
        ["Run ", code("kotidam scan tools"), " to see what is available on this computer."]),
      question("Can I use it from the terminal?",
        ["Yes. ", code("kotidam --help"), " lists every command. ", code("kotidam next <project>"), " shows where a project stands, and ", code("kotidam learn"), " lists the lessons."]),
      question("Something is not working.",
        ["Run ", code("kotidam doctor"), ". It checks the installation and suggests a fix for each problem it finds."]),
      question("Why does the page ask me to open it from the terminal again?",
        "For your protection the page opens only through a one-time link, and it signs you out after a period without use or when the program restarts.",
        ["Run ", code("kotidam open"), " for a new link."])),

    h("h2", {}, "Taking your data out, or removing it"),
    h("div", { class: "card" },
      h("ul", {},
        h("li", {}, h("b", {}, "One project: "), "open it, then “Numbers, export and delete” on its overview. Designs and findings have their own export buttons on their pages."),
        h("li", {}, h("b", {}, "The whole picture of one project: "), "its Review page downloads the assurance record: every decision, scan and open item in one file with a checksum."),
        h("li", {}, h("b", {}, "Everything, as a backup: "), code("kotidam backup"), ". Bring it back with ", code("kotidam restore <file>"), "."),
        h("li", {}, h("b", {}, "Delete one project: "), "“Delete this project” on its overview. This cannot be undone."),
        h("li", {}, h("b", {}, "Delete everything: "), code("kotidam uninstall"), " removes the data folder after asking you to confirm. Then remove the program with the tool that installed it, for example ", code("pip uninstall kotidam"), ", or delete the unpacked package folder."),
        h("li", {}, h("b", {}, "Quiz results: "), "“Forget my results” at the bottom of the Learn page."))),

    h("h2", {}, "Using the keyboard"),
    h("div", { class: "card" },
      h("ul", {},
        h("li", {}, "Tab and Shift+Tab move between links, buttons and fields. Enter or Space activates them."),
        h("li", {}, "“Skip to content” is the first stop on every page."),
        h("li", {}, "In the design diagram, Tab reaches each part and arrow, Enter selects it, the arrow keys move a part, and Ctrl+Z undoes."),
        h("li", {}, "The Light and Dark buttons at the top right choose the colours. Your choice is remembered in this browser."))),

    h("p", { class: "muted small gap-top" }, `Kotidam ${meta.version}. `,
      meta.standards.map((s) => `${s.name} ${s.version}`).join(" and "), ", both licensed CC BY-SA 4.0."),
  );
}
