// A project's Review page: the release gate, and the assurance record to take away.
import { api } from "/ui/api.js";
import { download, fail, h, show } from "/ui/dom.js";
import { projectFrame, setTitle } from "/ui/shell.js";

const HEADLINE = {
  pass: "Nothing in this record blocks a release",
  fail: "Something blocks a release",
  incomplete: "Kotidam cannot say yet",
};

function checkRow(check) {
  const many = check.items.length;
  return h("li", { class: `check ${check.outcome}` },
    h("span", { class: `tag gate-${check.outcome}` }, check.outcome_word),
    h("div", {},
      h("b", {}, check.title),
      h("p", {}, check.detail),
      check.exception ? h("p", { class: "small" },
        `Excepted until ${check.exception.expires} by ${check.exception.owner}: ${check.exception.reason}`) : null,
      many ? h("details", {},
        h("summary", {}, many === 1 ? "Show the one item" : `Show ${many} items`),
        h("ul", { class: "plain" }, check.items.map((item) => h("li", {}, item)))) : null));
}

export async function reviewPage(id) {
  const [project, gate] = await Promise.all([
    api.get(`/api/projects/${id}`), api.get(`/api/projects/${id}/gate`)]);
  setTitle(`Review · ${project.name}`);
  const status = h("p", { role: "status" });
  const save = async (format) => {
    const text = await api.text(`/api/projects/${id}/assurance?format=${format}`);
    download(`kotidam-assurance.${format === "json" ? "json" : "md"}`, text,
      format === "json" ? "application/json" : "text/markdown");
    status.replaceChildren("Saved to your downloads folder.");
  };
  const asked = gate.checks.filter((check) => check.outcome !== "skipped");
  // What blocks comes first, then what cannot be answered yet.
  const open = [...asked.filter((check) => check.outcome === "fail"),
    ...asked.filter((check) => check.outcome === "incomplete")];
  const fine = asked.filter((check) => check.outcome === "pass" || check.outcome === "excepted");
  show(
    projectFrame(project, "review"),
    h("h1", {}, "Review"),
    h("p", { class: "lead" }, "Before a release, Kotidam checks this project's record against a fixed set of rules. The rules only read what you have recorded. No AI is involved."),
    h("section", { class: `gate-verdict ${gate.outcome}`, "aria-labelledby": "verdict-title" },
      h("div", { class: "eyebrow" }, "Release check"),
      h("h2", { id: "verdict-title" }, HEADLINE[gate.outcome]),
      h("p", {}, gate.summary)),
    open.length ? h("section", {},
      h("h2", {}, "What stands in the way"),
      h("ul", { class: "checks" }, open.map(checkRow))) : null,
    open.length
      ? h("details", { class: "more" },
        h("summary", {}, `What is in order (${fine.length})`),
        h("ul", { class: "checks gap-top" }, fine.map(checkRow)))
      : h("section", {},
        h("h2", {}, "What was checked"),
        h("ul", { class: "checks" }, fine.map(checkRow))),
    h("p", { class: "notice" }, gate.notice),
    h("h2", {}, "Take the record with you"),
    h("p", { class: "prose" }, "The assurance record is one file with the scope, the exact standards, every decision with its reason and date, the scans and their limits, what is still open, and this result. It carries a checksum, so a damaged or edited copy can be recognised. A checksum is not a signature."),
    h("div", { class: "row" },
      h("button", { type: "button", class: "primary", onclick: () => save("json").catch((e) => status.replaceChildren(fail(e))) }, "Download the record (JSON)"),
      h("button", { type: "button", onclick: () => save("markdown").catch((e) => status.replaceChildren(fail(e))) }, "Download a readable copy (Markdown)")),
    status,
    h("details", { class: "more" },
      h("summary", {}, "Use this in a build pipeline, or with your own rules"),
      h("p", { class: "gap-top" }, "The same check runs from a terminal. It ends with 0 when the record passes, 1 when something blocks, and 3 when Kotidam cannot say yet."),
      h("pre", { class: "code" }, `kotidam gate "${project.name}"`),
      h("p", {}, "A build server needs no Kotidam data: export the record here, commit it, and check the file."),
      h("pre", { class: "code" }, "kotidam gate --record kotidam-assurance.json"),
      h("p", {}, "This page uses the built-in rules. To change them, write a policy file and pass it with ", h("code", {}, "--policy"), ". Start from:"),
      h("pre", { class: "code" }, "kotidam gate --print-policy > kotidam-policy.yaml")),
  );
}
