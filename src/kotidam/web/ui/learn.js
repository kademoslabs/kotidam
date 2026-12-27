// Lessons and exercises: fixed text shipped with Kotidam. No model and no network are involved.
import { api } from "/ui/api.js";
import { citation, fail, h, show } from "/ui/dom.js";
import { crumbs, setNav, setTitle } from "/ui/shell.js";

const LANGUAGE = { python: "Python", typescript: "TypeScript" };

function score(result) {
  return result ? `Quiz: ${result.correct} of ${result.total}` : null;
}

// One lesson as a card. With reasons, it also says why it fits the project.
export function lessonCard(lesson) {
  return h("a", { class: "card link-card", href: `#/learn/${lesson.id}` },
    h("span", { class: "eyebrow" }, lesson.topic),
    h("b", {}, lesson.title),
    lesson.reasons
      ? lesson.reasons.map((reason) => h("span", { class: "small" }, reason))
      : h("span", { class: "muted small" }, lesson.summary),
    h("span", { class: "meta" }, `About ${lesson.minutes} minutes`,
      lesson.result ? h("span", { class: "tag done gap-left" }, score(lesson.result)) : null));
}

export async function learnPage() {
  setNav("learn");
  setTitle("Learn");
  const lessons = await api.get("/api/lessons");
  const status = h("p", { role: "status" });
  const taken = lessons.filter((lesson) => lesson.result).length;
  show(
    h("h1", {}, "Learn"),
    h("p", { class: "lead" }, "Short lessons on the subjects that cause most security problems, each with examples in Python and TypeScript and a few questions to check your understanding. They work offline and need no AI."),
    h("h2", {}, "Lessons"),
    h("div", { class: "lessons" }, lessons.filter((l) => l.kind === "lesson").map(lessonCard)),
    h("h2", {}, "Exercises"),
    h("p", { class: "muted" }, "Practise on an invented application. Nothing here touches your own projects."),
    h("div", { class: "lessons" }, lessons.filter((l) => l.kind === "exercise").map(lessonCard)),
    h("details", { class: "more" },
      h("summary", {}, "Your quiz results"),
      h("p", { class: "muted gap-top" }, taken
        ? `Results for ${taken} of ${lessons.length} are kept on this computer, so that you can see what you have done. They are not sent anywhere or compared with anyone.`
        : "No results yet. When you answer a lesson's questions, the score is kept on this computer only."),
      taken ? h("button", { type: "button", onclick: async () => {
        try { await api.del("/api/lessons/results"); await learnPage(); }
        catch (error) { status.replaceChildren(fail(error)); }
      } }, "Forget my results") : null,
      status),
  );
}

function paragraphs(text) {
  return text.trim().split(/\n\s*\n/).map((part) => h("p", {}, part.trim()));
}

function pattern(item) {
  return h("section", { class: "card" },
    h("h3", {}, item.title),
    h("p", { class: "muted" }, item.why),
    item.examples.map((example) => h("div", {},
      h("p", { class: "eyebrow gap-top" }, LANGUAGE[example.language]),
      h("div", { class: "compare" },
        h("div", { class: "avoid" }, h("p", { class: "label" }, "Avoid"), h("pre", { class: "code" }, example.avoid.trimEnd())),
        h("div", { class: "prefer" }, h("p", { class: "label" }, "Prefer"), h("pre", { class: "code" }, example.prefer.trimEnd()))))));
}

function numbered(code) {
  return h("pre", { class: "code" }, code.trimEnd().split("\n").map((line, index) =>
    h("div", {}, `${String(index + 1).padStart(3)}  ${line}`)));
}

function quiz(lesson) {
  const status = h("p", { role: "status" });
  const verdicts = lesson.questions.map(() => h("div", { "aria-live": "polite" }));
  const summary = h("p", { role: "status" });
  const form = h("form", { class: "quiz", onsubmit: async (event) => {
    event.preventDefault();
    status.replaceChildren();
    const answers = lesson.questions.map((_, index) => {
      const chosen = form.querySelector(`input[name=q${index}]:checked`);
      return chosen ? Number(chosen.value) : -1;
    });
    if (answers.includes(-1)) {
      status.replaceChildren(fail(new Error("Answer every question before checking.")));
      return;
    }
    try {
      const result = await api.post(`/api/lessons/${lesson.id}/answers`, { answers });
      result.questions.forEach((marked, index) => {
        verdicts[index].replaceChildren(h("div", { class: `verdict ${marked.correct ? "right" : "wrong"}` },
          h("b", {}, marked.correct ? "Right." : `Not quite. The best answer is: ${lesson.questions[index].options[marked.answer]}`),
          marked.why));
      });
      summary.replaceChildren(h("b", {}, `${result.correct} of ${result.total} right. `),
        "The score is kept on this computer only. You can answer again whenever you like.");
    } catch (error) { status.replaceChildren(fail(error)); }
  } },
    lesson.questions.map((question, index) => h("fieldset", {},
      h("legend", {}, `${index + 1}. ${question.text}`),
      question.options.map((option, value) => h("label", { class: "choice" },
        h("input", { type: "radio", name: `q${index}`, value }), option)),
      verdicts[index])),
    status,
    h("div", { class: "row" }, h("button", { type: "submit", class: "primary" }, "Check my answers"), summary));
  return form;
}

export async function lessonPage(id) {
  setNav("learn");
  const lesson = await api.get(`/api/lessons/${id}`);
  setTitle(lesson.title);
  show(
    crumbs([["Learn", "#/learn"], [lesson.title, null]]),
    h("div", { class: "eyebrow" }, `${lesson.topic} · about ${lesson.minutes} minutes`),
    h("h1", {}, lesson.title),
    h("p", { class: "lead" }, lesson.summary),
    lesson.sections.map((section) => h("section", { class: "prose" },
      h("h2", {}, section.heading), paragraphs(section.text))),
    lesson.scenario ? h("section", {},
      h("h2", {}, "The scenario"),
      h("div", { class: "prose" }, paragraphs(lesson.scenario.text)),
      lesson.scenario.code ? numbered(lesson.scenario.code.text) : null) : null,
    lesson.patterns.length ? h("section", {},
      h("h2", {}, "Patterns to use"),
      h("p", { class: "muted" }, "Invented examples that show the idea. Adapt them to your own code and libraries."),
      lesson.patterns.map(pattern)) : null,
    h("section", {},
      h("h2", {}, "When reviewing code, ask"),
      h("ul", { class: "prose" }, lesson.review.map((question) => h("li", {}, question)))),
    h("section", {},
      h("h2", {}, "What the standards say"),
      h("p", { class: "muted" }, "Quoted from the OWASP standards, licensed CC BY-SA 4.0. The lesson explains them; it does not replace them."),
      h("div", { class: "card" }, lesson.requirements.map((r) => h("div", { class: "found" },
        h("span", { class: "cite" }, citation(r.id)), h("div", {}, r.text)))),
      lesson.cwe.length ? h("p", { class: "muted small" }, `Related weakness numbers: ${lesson.cwe.join(", ")}.`) : null),
    h("section", {},
      h("h2", {}, "Check your understanding"),
      lesson.result ? h("p", { class: "muted" }, `Last time: ${lesson.result.correct} of ${lesson.result.total} right.`) : null,
      quiz(lesson)),
    h("p", { class: "muted small gap-top" }, `${lesson.source} Licence ${lesson.licence}. General teaching material: it does not know your code, and the examples are invented.`),
  );
}
