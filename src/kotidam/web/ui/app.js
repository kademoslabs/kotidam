import { reviewPage } from "/ui/review.js";
import { api, hasSession, signInFromLink, signOut, signOutIfIdle } from "/ui/api.js";
import { checksPage, closeChecks } from "/ui/checks.js";
import { closeDesign, designPage, designsPanel, leaveDesign } from "/ui/design.js";
import { LABELS, citation, download, fail, h, show, tag } from "/ui/dom.js";
import { helpPage } from "/ui/help.js";
import { learnPage, lessonCard, lessonPage } from "/ui/learn.js";
import { projectFrame, setNav, setTitle } from "/ui/shell.js";

let meta = null;

function signedOutPage(message) {
  document.getElementById("sign-out").hidden = true;
  document.getElementById("nav").hidden = true;
  setTitle("Sign in");
  show(
    h("img", { class: "signin-mark", src: "/ui/favicon.svg", alt: "", width: "56", height: "56" }),
    h("h1", {}, "Open Kotidam from your terminal"),
    message ? h("p", { class: "error", role: "alert" }, message) : null,
    h("p", { class: "lead" }, "For your protection, this page only opens through a one-time link."),
    h("div", { class: "card" },
      h("p", {}, "In a terminal, run:"),
      h("pre", { class: "code" }, "kotidam open"),
      h("p", { class: "muted" }, "If Kotidam is not running yet, run ", h("code", {}, "kotidam start"), ".")),
  );
}

// ---- home -----------------------------------------------------------------

const STATE_WORD = { done: "Done", todo: "To do", attention: "Look again" };

async function homePage() {
  setNav("projects");
  setTitle("Projects");
  const projects = await api.get("/api/projects");
  const status = h("p", { role: "status" });
  const picker = h("input", { type: "file", accept: "application/json,.json", hidden: true,
    onchange: async (event) => {
      const file = event.target.files[0];
      if (!file) return;
      try {
        const project = await api.post("/api/projects/import", await file.text());
        location.hash = `#/p/${project.id}`;
      } catch (error) { status.replaceChildren(fail(error)); }
    } });
  const sample = h("button", { type: "button", onclick: async () => {
    try {
      const project = await api.post("/api/projects/sample");
      location.hash = `#/p/${project.id}`;
    } catch (error) { status.replaceChildren(fail(error)); }
  } }, "Look at a sample project");
  const actions = h("div", { class: "row" },
    h("a", { class: "button primary", href: "#/new" }, "Start a new project"),
    sample,
    h("button", { type: "button", class: "quiet", onclick: () => picker.click() }, "Import a project file"),
    picker);

  if (!projects.length) {
    show(
      h("h1", {}, "Welcome to Kotidam"),
      h("p", { class: "lead" },
        "Kotidam helps you build security into an application, one step at a time. ",
        "Everything you enter stays on this computer."),
      h("ol", { class: "welcome" },
        h("li", {}, h("b", {}, "Describe your application"),
          h("span", { class: "muted" }, "Answer a few questions. “Not sure” is a fine answer.")),
        h("li", {}, h("b", {}, "See what applies"),
          h("span", { class: "muted" }, "Get the security requirements that fit, from the OWASP standards, in plain language.")),
        h("li", {}, h("b", {}, "Work through it"),
          h("span", { class: "muted" }, "Think through the design, check the code, and record what has been done."))),
      actions, status,
      h("p", { class: "muted gap-top" }, "New to this? The sample project is already filled in, so you can look around first. ",
        h("a", { href: "#/learn" }, "Short lessons"), " are there whenever you want them."));
    return;
  }
  show(
    h("div", { class: "pagehead" }, h("div", {}, h("h1", {}, "Your projects")), actions),
    status,
    h("div", { class: "projects" }, projects.map((project) => h("div", { class: "card" },
      h("h2", {}, h("a", { href: `#/p/${project.id}` }, project.name)),
      h("div", { class: "muted small" },
        `Level ${project.target_level} · ${project.pathway.done} of ${project.pathway.total} stages complete`),
      h("div", { class: "meter", role: "presentation" }, h("span", { class: `w${project.pathway.done}` })),
      h("p", {}, h("b", {}, "Next: "), project.pathway.next.detail)))),
  );
}

// ---- new project wizard -----------------------------------------------------

function wizardPage() {
  setNav("projects");
  setTitle("New project");
  const steps = meta.questionnaire;
  const answers = {};
  for (const step of steps) for (const q of step.questions) answers[q.name] = "unknown";
  const state = { step: -1, name: "", description: "" };

  function questionField(q) {
    return h("fieldset", {},
      h("legend", {}, q.text),
      h("p", { class: "help" }, q.help),
      q.options.map((option) => h("label", { class: "choice" },
        h("input", { type: "radio", name: q.name, value: option.value,
          checked: answers[q.name] === option.value,
          onchange: () => { answers[q.name] = option.value; } }),
        option.label)));
  }

  async function render() {
    const total = steps.length + 2;
    const heading = h("p", { class: "steps" }, `Step ${state.step + 2} of ${total}`);
    const back = h("button", { type: "button", onclick: () => { state.step -= 1; render(); } }, "Back");
    const status = h("p", { role: "status" });

    if (state.step === -1) {
      const name = h("input", { type: "text", id: "name", maxlength: 120, value: state.name, required: true });
      const description = h("textarea", { id: "description", maxlength: 4000 }, state.description);
      show(h("h1", {}, "Start a new project"), heading,
        h("form", { onsubmit: (event) => {
          event.preventDefault();
          state.name = name.value.trim();
          state.description = description.value.trim();
          if (!state.name) { status.replaceChildren(fail(new Error("Give the project a name."))); return; }
          state.step = 0; render();
        } },
          h("label", { for: "name" }, "What is the application called?"), name,
          h("label", { for: "description" }, "What does it do? (optional)"), description,
          h("p", { class: "help" }, "This stays on your computer."),
          status,
          h("div", { class: "row" }, h("a", { class: "button", href: "#/" }, "Cancel"),
            h("button", { class: "primary", type: "submit" }, "Continue"))));
      return;
    }

    if (state.step < steps.length) {
      const step = steps[state.step];
      const questions = step.questions.filter(
        (q) => !(q.name.startsWith("ai_") && answers.ai === "none"));
      show(h("h1", {}, step.title), heading,
        h("p", { class: "muted" }, "Not sure is a fine answer. We will flag what needs a decision later."),
        questions.map(questionField),
        h("div", { class: "row" }, back,
          h("button", { class: "primary", type: "button",
            onclick: () => { state.step += 1; render(); } }, "Continue")));
      return;
    }

    const suggestion = await api.post("/api/suggest-level", { profile: answers });
    let level = suggestion.suggested_level;
    const descriptions = {
      1: "Level 1 — the essential defences",
      2: "Level 2 — recommended for most applications",
      3: "Level 3 — for high-assurance systems",
    };
    show(h("h1", {}, "How thorough should the list be?"), heading,
      h("div", { class: "next" },
        h("p", {}, h("b", {}, `We suggest level ${suggestion.suggested_level}.`)),
        h("p", {}, suggestion.rationale)),
      h("fieldset", {}, h("legend", {}, "Choose a level"),
        [1, 2, 3].map((n) => h("label", { class: "choice" },
          h("input", { type: "radio", name: "level", value: n, checked: n === level,
            onchange: () => { level = n; } }), descriptions[n]))),
      h("p", { class: "muted" },
        "The level is a starting point you can change later. It is not a certificate."),
      status,
      h("div", { class: "row" }, back,
        h("button", { class: "primary", type: "button", onclick: async (event) => {
          event.target.disabled = true;
          try {
            const project = await api.post("/api/projects", {
              name: state.name, description: state.description, profile: answers, target_level: level });
            location.hash = `#/p/${project.id}`;
          } catch (error) { event.target.disabled = false; status.replaceChildren(fail(error)); }
        } }, "Create my requirements list")));
  }
  render();
}

// ---- a project: overview ------------------------------------------------------

async function overviewPage(id) {
  const [project, path, suggested] = await Promise.all([
    api.get(`/api/projects/${id}`), api.get(`/api/projects/${id}/pathway`),
    api.get(`/api/projects/${id}/lessons`)]);
  setTitle(project.name);
  const status = h("p", { role: "status" });
  const a = project.summary.applicability;
  const v = project.summary.verification_of_applicable;
  const exportAs = async (format) => {
    const text = await api.text(`/api/projects/${id}/export?format=${format}`);
    download(`kotidam-requirements.${format === "json" ? "json" : "md"}`, text,
      format === "json" ? "application/json" : "text/markdown");
  };
  const next = path.next;
  show(
    projectFrame(project, "overview"),
    h("h1", {}, project.name),
    project.description ? h("p", { class: "lead" }, project.description) : null,
    project.is_sample ? h("p", { class: "notice" }, "This is a sample with invented answers. Change anything; delete it when you are done.") : null,
    h("section", { class: "hero", "aria-labelledby": "next-title" },
      h("div", {},
        h("div", { class: "eyebrow" }, "Your next step"),
        h("h2", { id: "next-title" }, next.title),
        h("p", {}, next.detail)),
      next.to ? h("a", { class: "button primary", href: `#/p/${id}/${next.to}` }, next.action) : null),
    h("h2", {}, `Where this project stands (${path.done} of ${path.total} complete)`),
    h("ol", { class: "path" }, path.stages.map((stage) =>
      h("li", { class: `stage ${stage.state}${stage.current ? " current" : ""}` },
        h("div", {},
          h("b", {}, stage.title), h("span", { class: `tag ${stage.state}` }, STATE_WORD[stage.state]),
          h("p", {}, stage.detail)),
        h("a", { class: "button", href: `#/p/${id}/${stage.to}`,
          "aria-label": `${stage.action}: ${stage.title}` }, stage.action)))),
    suggested.length ? h("section", {},
      h("h2", {}, "Worth reading for this project"),
      h("div", { class: "lessons" }, suggested.slice(0, 3).map((lesson) => lessonCard(lesson)))) : null,
    h("details", { class: "more" },
      h("summary", {}, "Numbers, export and delete"),
      h("p", { class: "muted gap-top" }, `Level ${project.target_level}. ${project.level_rationale}`),
      h("div", { class: "tiles" },
        h("div", { class: "tile" }, h("b", {}, a.applicable), "apply"),
        h("div", { class: "tile" }, h("b", {}, a.unknown), "to be decided"),
        h("div", { class: "tile" }, h("b", {}, a.not_applicable), "do not apply"),
        h("div", { class: "tile" }, h("b", {}, v.pass), "met, with evidence"),
        h("div", { class: "tile" }, h("b", {}, v.not_assessed), "not assessed yet")),
      h("p", { class: "muted" }, "These numbers are a working record, not a statement of compliance."),
      h("div", { class: "row" },
        h("button", { type: "button", onclick: () => exportAs("markdown").catch((e) => status.replaceChildren(fail(e))) }, "Download as Markdown"),
        h("button", { type: "button", onclick: () => exportAs("json").catch((e) => status.replaceChildren(fail(e))) }, "Download as JSON"),
        h("button", { type: "button", class: "danger", onclick: async () => {
          if (!window.confirm(`Delete “${project.name}” and all its decisions and evidence? This cannot be undone.`)) return;
          try { await api.del(`/api/projects/${id}`); location.hash = "#/"; }
          catch (error) { status.replaceChildren(fail(error)); }
        } }, "Delete this project")),
      status),
  );
}

async function designTab(id) {
  const [project, panel] = await Promise.all([api.get(`/api/projects/${id}`), designsPanel(id)]);
  setTitle(`Design · ${project.name}`);
  show(projectFrame(project, "design"), panel);
}

// ---- a project: requirements --------------------------------------------------

async function requirementsPage(id) {
  const view = { filter: "applicable", detail: null, askResult: null };
  let project;
  let requirements;

  async function load() {
    [project, requirements] = await Promise.all([
      api.get(`/api/projects/${id}`), api.get(`/api/projects/${id}/requirements`)]);
  }

  function requirementRow(r) {
    return h("button", { class: "req", type: "button", onclick: () => openDetail(r.id) },
      h("code", {}, citation(r.id)), " ", tag(r.applicability),
      r.applicability === "applicable" ? tag(r.verification) : null,
      r.has_guidance ? h("span", { class: "tag" }, "Plain-language help") : null,
      h("div", {}, r.text));
  }

  function grouped(rows) {
    const out = [];
    let chapter = null;
    for (const r of rows) {
      const key = `${r.standard_id}/${r.chapter_id}`;
      if (key !== chapter) {
        chapter = key;
        out.push(h("h3", {}, `${r.standard_id.split(":")[0].toUpperCase()} ${r.chapter_id} · ${r.chapter_name}`));
      }
      out.push(requirementRow(r));
    }
    return out;
  }

  async function openDetail(requirementId) {
    view.detail = await api.get(`/api/projects/${id}/requirements/${encodeURIComponent(requirementId)}`);
    render();
  }

  function detailPage(r) {
    const status = h("p", { role: "status" });
    const rationale = h("textarea", { id: "rationale", maxlength: 4000 }, r.decided_by === "user" ? r.rationale : "");
    const applies = h("select", { id: "applies" },
      ["applicable", "not_applicable", "unknown"].map((value) =>
        h("option", { value, selected: value === r.applicability }, LABELS[value])));
    const verdict = h("select", { id: "verdict" },
      ["not_assessed", "pass", "fail"].map((value) =>
        h("option", { value, selected: value === r.verification }, LABELS[value])));
    const method = h("select", { id: "method" },
      ["automated_test", "manual_review", "design_evidence"].map((value) =>
        h("option", { value, selected: value === r.method }, LABELS[value])));
    const evidence = h("textarea", { id: "evidence", maxlength: 4000 }, r.evidence);

    async function save(action) {
      try { view.detail = await action(); await load(); render(); }
      catch (error) { status.replaceChildren(fail(error)); }
    }
    const base = `/api/projects/${id}/requirements/${encodeURIComponent(r.id)}`;

    return [
      h("p", {}, h("button", { type: "button", class: "quiet", onclick: () => { view.detail = null; render(); } }, "← Back to the list")),
      h("h1", {}, r.section_name),
      h("p", { class: "cite" }, `${citation(r.id)} · ${r.chapter_name} · Level ${r.level}`),
      h("blockquote", { class: "quote" }, r.text),
      h("p", { class: "muted" }, "Quoted from the OWASP standard, licensed CC BY-SA 4.0."),
      r.guidance.map((g) => h("div", { class: "card" },
        h("h2", {}, "In plain language"),
        h("p", {}, g.summary),
        h("h3", {}, "Why it matters"), h("p", {}, g.why),
        h("h3", {}, "What to do"), h("p", {}, g.how),
        h("p", { class: "muted" }, `Kotidam guidance (${g.title}), licensed ${g.licence}. It explains the requirement; it does not replace it.`))),
      r.lesson ? h("p", {}, "Want the background? Read the lesson ",
        h("a", { href: `#/learn/${r.lesson.id}` }, r.lesson.title), ".") : null,
      h("div", { class: "card" },
        h("h2", {}, "Does it apply to this project?"),
        h("p", {}, tag(r.applicability), " ", r.rationale),
        h("p", { class: "muted" }, r.decided_by === "rule"
          ? "Decided from your answers. You can overrule it."
          : "Decided by you."),
        h("label", { for: "applies" }, "Change to"), applies,
        h("label", { for: "rationale" }, "Why? (needed when it does not apply)"), rationale,
        h("p", {}, h("button", { type: "button", onclick: () => save(() =>
          api.put(`${base}/applicability`, { applicability: applies.value, rationale: rationale.value })) },
        "Save decision"))),
      r.applicability === "applicable" ? h("div", { class: "card" },
        h("h2", {}, "Has it been met?"),
        h("p", {}, tag(r.verification)),
        h("label", { for: "verdict" }, "Status"), verdict,
        h("label", { for: "method" }, "How was it checked?"), method,
        h("label", { for: "evidence" }, "Where is the evidence? (a test name, document or review)"), evidence,
        h("p", { class: "help" }, "Do not paste passwords, keys or personal data here."),
        h("p", {}, h("button", { type: "button", onclick: () => save(() =>
          api.put(`${base}/verification`, verdict.value === "not_assessed"
            ? { status: "not_assessed" }
            : { status: verdict.value, method: method.value, evidence: evidence.value })) },
        "Save status"))) : null,
      status,
    ];
  }

  function askPanel() {
    const question = h("input", { type: "text", id: "ask", maxlength: 500,
      placeholder: "For example: how should passwords be stored?" });
    const output = h("div", { "aria-live": "polite" });
    function renderResult(result) {
      output.replaceChildren(
        result.notice ? h("p", { class: "notice" }, result.notice) : "",
        result.answer ? h("div", { class: "answer" },
          h("p", {}, result.answer.text),
          h("p", { class: "cite" }, "Based on: ", result.answer.citations.map(citation).join(", ")),
          h("p", { class: "muted" },
            `Written by the local AI model ${result.answer.model}. It can be wrong; the requirements below are the authority.`)) : "",
        result.redactions ? h("p", { class: "muted" },
          `${result.redactions} thing(s) that looked like secrets or personal details were removed before the model saw your question.`) : "",
        result.results.length ? h("h3", {}, "Matching requirements") : "",
        ...result.results.map(requirementRow));
    }
    if (view.askResult) renderResult(view.askResult);
    return h("div", { class: "card" },
      h("form", { onsubmit: async (event) => {
        event.preventDefault();
        if (question.value.trim().length < 2) return;
        output.replaceChildren(h("p", { class: "muted" }, "Searching…"));
        try {
          view.askResult = await api.post(`/api/projects/${id}/ask`, { question: question.value });
          renderResult(view.askResult);
        } catch (error) { output.replaceChildren(fail(error)); }
      } },
        h("label", { for: "ask" }, "Ask about your requirements"),
        h("div", { class: "row" }, h("div", { class: "grow" }, question),
          h("button", { type: "submit" }, "Search")),
        h("p", { class: "help" }, meta.ai.enabled && meta.ai.ready
          ? `Searches your list, then the local AI model (${meta.ai.model}) explains what it finds.`
          : "Searches your list by keyword. No AI is involved.")),
      output);
  }

  function render() {
    setTitle(`Requirements · ${project.name}`);
    if (view.detail) { show(projectFrame(project, "requirements", citation(view.detail.id)), detailPage(view.detail)); return; }
    const a = project.summary.applicability;
    const v = project.summary.verification_of_applicable;
    const filters = [
      ["applicable", `Apply (${a.applicable})`],
      ["unknown", `To be decided (${a.unknown})`],
      ["not_applicable", `Do not apply (${a.not_applicable})`],
      ["stale", `Evidence out of date (${v.stale})`],
      ["fail", `Not met (${v.fail})`],
      ["pass", `Met (${v.pass})`],
    ];
    if (view.filter === "applicable" && a.unknown && !view.chosen) view.filter = "unknown";
    const rows = requirements.filter((r) =>
      ["applicable", "unknown", "not_applicable"].includes(view.filter)
        ? r.applicability === view.filter
        : r.applicability === "applicable" && r.verification === view.filter);
    show(
      projectFrame(project, "requirements"),
      h("h1", {}, "Requirements"),
      h("p", { class: "lead" }, "The security requirements that fit this application, from the OWASP standards. Open one to read it in plain language, decide whether it applies, and record how it was met."),
      h("div", { class: "next" }, h("b", {}, "Your next step: "), project.summary.next_step.text),
      askPanel(),
      h("div", { class: "row gap-top", role: "group", "aria-label": "Filter requirements" },
        filters.map(([value, label]) => h("button", { type: "button",
          class: value === view.filter ? "primary" : "", "aria-pressed": String(value === view.filter),
          onclick: () => { view.filter = value; view.chosen = true; render(); } }, label))),
      h("div", { id: "list" }, rows.length ? grouped(rows) : h("p", { class: "muted gap-top" }, "Nothing in this group.")),
    );
  }

  await load();
  render();
}

// ---- routing ----------------------------------------------------------------

async function route() {
  if (!hasSession()) { closeDesign(); signedOutPage(); return; }
  if (!leaveDesign()) return;
  closeChecks();
  document.getElementById("sign-out").hidden = false;
  document.getElementById("nav").hidden = false;
  try {
    if (!meta) {
      meta = await api.get("/api/meta");
      document.getElementById("footer").replaceChildren(
        h("p", {}, meta.privacy),
        h("p", {}, `AI assistant: ${meta.ai.detail}`),
        h("p", {}, `Kotidam ${meta.version} · `,
          meta.standards.map((s) => `${s.name} ${s.version} (${s.licence})`).join(" · ")));
    }
    const path = location.hash.replace(/^#/, "") || "/";
    const id = "([0-9a-f-]{36})";
    const match = (pattern) => new RegExp(`^/p/${id}${pattern}$`).exec(path);
    const design = match(`/d/${id}`);
    const lesson = /^\/learn\/([a-z][a-z0-9-]{2,40})$/.exec(path);
    let found;
    if (path === "/new") wizardPage();
    else if (path === "/learn") await learnPage();
    else if (lesson) await lessonPage(lesson[1], meta);
    else if (path === "/help") await helpPage(meta);
    else if (design) await designPage(design[1], design[2]);
    else if ((found = match("/checks"))) await checksPage(found[1]);
    else if ((found = match("/requirements"))) await requirementsPage(found[1]);
    else if ((found = match("/design"))) await designTab(found[1]);
    else if ((found = match("/review"))) await reviewPage(found[1]);
    else if ((found = match(""))) await overviewPage(found[1]);
    else await homePage();
  } catch (error) {
    if (hasSession()) {
      setTitle("Something went wrong");
      show(h("h1", {}, "Something went wrong"), fail(error),
        h("p", {}, h("a", { href: "#/" }, "Back to your projects")));
    }
  }
}

window.addEventListener("hashchange", route);
setInterval(signOutIfIdle, 30000);
window.addEventListener("kotidam:signed-out", () => closeDesign() ||
  signedOutPage("You were signed out after a period of inactivity, or the server restarted."));
document.getElementById("sign-out").addEventListener("click", async () => {
  await signOut();
  closeDesign();
  meta = null;
  signedOutPage();
});

try {
  await signInFromLink();
  route();
} catch (error) {
  signedOutPage(error.message);
}
