// Checks on your code: run an approved scanner, or import results from one you already use.
import { api } from "/ui/api.js";
import { citation, download, fail, field, h, show } from "/ui/dom.js";

const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const SEVERITY = { critical: "Critical", high: "High", medium: "Medium", low: "Low",
  info: "For information", unknown: "Not rated" };
const REVIEW = { open: "Not decided", needs_investigation: "Needs investigation",
  confirmed: "Confirmed, to fix", mitigated: "Fixed", false_positive: "False alarm",
  accepted_risk: "Risk accepted", duplicate: "Duplicate" };
const KIND = { code: "In your code", secret: "Secret in a file", dependency: "Third-party part" };
let timer = null;

function stopWatching() {
  if (timer) clearTimeout(timer);
  timer = null;
}

// The short card on the project page.
export async function checksPanel(projectId) {
  const data = await api.get(`/api/projects/${projectId}/checks`);
  const s = data.summary;
  return h("section", {},
    h("h2", {}, "Checks on your code"),
    h("p", { class: "muted" }, "Run a scanner on your code, or bring in results from one you already use."),
    h("a", { class: "card link-card", href: `#/p/${projectId}/checks` },
      h("b", {}, s.scans ? `${plural(s.present, "finding")} from ${plural(s.scans, "scan")}` : "No checks yet"),
      h("div", { class: "muted" }, s.next_step.text)));
}

function when(scan) {
  if (scan.status === "running") return "started just now";
  return scan.age_days === 0 ? "today" : `${plural(scan.age_days, "day")} ago`;
}

function statusTag(scan) {
  if (scan.status === "success" && scan.stale) return h("span", { class: "tag stale" }, "Out of date");
  const look = { success: "pass", partial: "stale", failed: "fail", cancelled: "not_applicable",
    running: "unknown" }[scan.status];
  return h("span", { class: `tag ${look}` }, scan.status_word);
}

export async function checksPage(projectId) {
  stopWatching();
  const base = `/api/projects/${projectId}`;
  const here = location.hash;
  const status = h("p", { role: "status" });
  let project;
  let data;
  let findings;
  let inventory;
  // What the reader has opened stays open when the page is redrawn.
  const opened = new Set();
  // Findings whose evidence has been fetched, so it can be shown again after a redraw.
  const panels = new Map();
  let ai = false;
  let drawn = false;
  const keepOpen = (key) => ({ open: opened.has(key),
    ontoggle: (event) => { if (event.target.open) opened.add(key); else opened.delete(key); } });

  async function load() {
    let meta;
    [project, data, findings, inventory, meta] = await Promise.all([
      api.get(base), api.get(`${base}/checks`), api.get(`${base}/findings`),
      api.get(`${base}/inventory`), api.get("/api/meta")]);
    ai = Boolean(meta.ai.enabled);
    const known = new Set(findings.map((f) => f.id));
    for (const id of [...panels.keys()]) {
      if (!known.has(id)) panels.delete(id);
      else panels.set(id, await api.get(`${base}/findings/${id}/evidence`));
    }
  }

  async function act(work) {
    status.replaceChildren();
    try { await work(); await load(); render(); }
    catch (error) { status.replaceChildren(fail(error)); }
  }

  function folderCard() {
    const input = h("input", { type: "text", value: data.source || "", spellcheck: "false",
      placeholder: "/home/you/projects/my-app", autocomplete: "off" });
    return h("div", { class: "card" },
      h("h3", {}, "1. Where is the code?"),
      field("Folder on this computer", input,
        "The full path. Kotidam makes a private copy for each scan and never changes your folder. Links, version history and installed dependencies are left out of the copy."),
      h("div", { class: "row" },
        h("button", { type: "button", class: "primary",
          onclick: () => act(() => api.put(`${base}/source`, { path: input.value.trim() })) }, "Save folder"),
        data.source ? h("button", { type: "button",
          onclick: () => act(() => api.del(`${base}/source`)) }, "Forget folder") : null));
  }

  function toolsCard() {
    const running = data.scans.find((scan) => scan.status === "running");
    return h("div", { class: "card" },
      h("h3", {}, "2. Run a check"),
      h("p", { class: data.sandbox.ready ? "muted" : "notice warn" }, data.sandbox.reason),
      data.tools.map((tool) => {
        const busy = running && running.tool === tool.id;
        const can = data.sandbox.ready && tool.ready && data.source && !running;
        return h("div", { class: "found" },
          busy
            ? h("button", { type: "button",
              onclick: () => act(() => api.post(`${base}/scans/${running.id}/cancel`)) }, "Cancel")
            : h("button", { type: "button", disabled: !can,
              onclick: () => act(() => api.post(`${base}/scans`, { tool: tool.id })) }, "Run"),
          h("div", { class: "grow" },
            h("b", {}, tool.title), busy ? " · running…" : "",
            h("div", { class: "muted" }, tool.what),
            tool.ready ? null : h("div", { class: "muted" }, tool.problem, " ", tool.install_hint),
            tool.ready && tool.cautions.length
              ? h("details", { class: "plain" }, h("summary", {}, "What this check does not cover"),
                tool.cautions.map((text) => h("p", {}, text)))
              : null));
      }),
      data.source ? null : h("p", { class: "muted" }, "Save a folder first."),
      h("p", { class: "muted" }, "Kotidam does not install scanners or download their data. It uses what is already on this computer."));
  }

  function importCard() {
    const picker = h("input", { type: "file", accept: ".sarif,.json,application/json", hidden: true,
      onchange: (event) => {
        const file = event.target.files[0];
        event.target.value = "";
        if (!file) return;
        if (file.size > 20 * 1024 * 1024) {
          status.replaceChildren(fail(new Error("That file is larger than 20 MB.")));
          return;
        }
        act(async () => {
          const scan = await api.post(`${base}/scans/import`, await file.text());
          if (scan.already_imported) throw new Error("That exact file was already imported. Nothing was added.");
        });
      } });
    return h("div", { class: "card" },
      h("h3", {}, "Or bring in results you already have"),
      h("p", { class: "muted" }, "A SARIF 2.1.0 or CycloneDX JSON file from any scanner, up to 20 MB. It goes only to Kotidam on this computer. No scanner needs to be installed."),
      h("button", { type: "button", onclick: () => picker.click() }, "Import a results file"), picker);
  }

  function scanRow(scan) {
    const tool = data.tools.find((t) => t.id === scan.tool);
    const facts = [
      scan.kind === "import" ? "imported file" : "run by Kotidam",
      when(scan),
      scan.tool_version ? `version ${scan.tool_version}` : null,
      scan.data_version || null,
      scan.kind === "run" && scan.scope.files !== undefined ? `${plural(scan.scope.files, "file")} scanned` : null,
      ["success", "partial"].includes(scan.status)
        ? (scan.components_count ? plural(scan.components_count, "part") + " listed" : plural(scan.findings_count, "finding"))
        : null,
    ].filter(Boolean);
    const warnings = [
      scan.status === "success" && scan.stale ? "Your code has changed since this scan. Run it again." : null,
      scan.detail || null,
      ["failed", "cancelled"].includes(scan.status) && !scan.detail ? "This scan says nothing about your code." : null,
    ].filter(Boolean);
    return h("div", { class: "found" },
      h("div", { class: "grow" },
        statusTag(scan), h("b", {}, tool ? tool.title : scan.tool),
        h("div", { class: "muted" }, facts.join(" · ")),
        warnings.map((text) => h("div", {}, text)),
        scan.cautions.length
          ? h("details", { class: "plain", ...keepOpen(`scan:${scan.id}`) }, h("summary", {}, "Limits of this scan"),
            scan.cautions.map((text) => h("p", {}, text)),
            scan.snapshot_digest ? h("p", { class: "muted" }, `Fingerprint of the scanned copy: ${scan.snapshot_digest.slice(0, 16)}…`) : null)
          : null),
      scan.status === "running" ? null : h("button", { type: "button", "aria-label": `Remove this ${scan.tool} scan`,
        onclick: () => {
          if (window.confirm("Remove this scan and the findings only it reported?")) act(() => api.del(`${base}/scans/${scan.id}`));
        } }, "Remove"));
  }

  // ---- one finding: evidence, how to fix, and the decision --------------------------------

  async function openPanel(f) {
    status.replaceChildren();
    try { panels.set(f.id, await api.get(`${base}/findings/${f.id}/evidence`)); render(); }
    catch (error) { status.replaceChildren(fail(error)); }
  }

  function codeBlock(code) {
    if (!code.available) return h("p", { class: "muted" }, code.reason);
    return h("div", {},
      code.changed_since_scan ? h("p", { class: "notice warn" }, "This file has changed since it was scanned. The line numbers may no longer match.") : null,
      h("pre", { class: "code" }, code.lines.map((row) =>
        h("div", { class: row.target ? "hit" : null }, `${String(row.n).padStart(4)}  ${row.text}`))),
      h("p", { class: "muted" }, "Read from your source folder just now. Anything that looks like a secret is hidden. Kotidam does not keep this."));
  }

  function fixNotes(note) {
    if (!note) return h("p", { class: "muted" }, "Kotidam has no how-to-fix note for this kind of finding. The scanner's own message above is the best guide.");
    return h("div", {},
      h("p", {}, h("b", {}, note.title)),
      h("p", {}, note.lesson),
      h("ol", { class: "steps" }, note.steps.map((step) => h("li", {}, step))),
      note.example ? h("div", {},
        h("p", { class: "muted" }, "Before"), h("pre", { class: "code" }, note.example.before),
        h("p", { class: "muted" }, "After"), h("pre", { class: "code" }, note.example.after)) : null,
      h("p", {}, h("b", {}, "Check the fix: "), note.verify),
      h("p", { class: "muted" }, `General advice, not written for your code. ${note.source} Licence ${note.licence}.`));
  }

  function decisionForm(f, view) {
    const current = f.review.state === "open" ? "needs_investigation" : f.review.state;
    const choice = h("select", {}, [
      ["needs_investigation", "Needs investigation: I do not know yet"],
      ["confirmed", "Confirmed: it is real and will be fixed"],
      ["mitigated", "Fixed: the problem has been dealt with"],
      ["false_positive", "False alarm: the scanner is wrong here"],
      ["accepted_risk", "Risk accepted for now: real, and we will live with it for a while"],
      ["duplicate", "Duplicate: the same as another finding"],
    ].map(([value, text]) => h("option", { value, selected: value === current }, text)));
    const reason = h("textarea", { rows: "2", maxlength: "1000" }, f.review.rationale || "");
    const proof = h("textarea", { rows: "2", maxlength: "1000" }, f.review.evidence || "");
    const owner = h("input", { type: "text", maxlength: "80", value: f.review.owner || "" });
    const until = h("input", { type: "date", value: f.review.expires_on || "" });
    const others = view.finding.candidates;
    const same = h("select", {}, findings.filter((o) => o.id !== f.id && o.review.state !== "duplicate")
      .map((o) => h("option", { value: o.id, selected: o.id === f.review.duplicate_of },
        `${o.title.slice(0, 70)} · ${o.path || o.package}${o.line ? `:${o.line}` : ""}${others.some((c) => c.id === o.id) ? " (suggested)" : ""}`)));
    const carry = h("input", { type: "checkbox" });
    const proofField = field("What did you check?", proof, "A test, a file and line, or what you did to confirm it. Needed for a false alarm or a fix.");
    const ownerField = field("Who accepts this risk?", owner);
    const untilField = field("Until when?", until, "At most one year. After that date Kotidam asks you to look again.");
    const sameField = h("div", {},
      others.map((c) => h("p", { class: "muted" }, `Suggestion: “${c.title.slice(0, 80)}”. ${c.reason}`)),
      field("Which finding is it the same as?", same),
      f.review.state !== "open" && f.review.state !== "duplicate"
        ? h("label", { class: "choice" }, carry, " Copy my current decision about this finding to that one") : null);
    const note = h("p", { class: "muted" });
    const sync = () => {
      const value = choice.value;
      proofField.hidden = !["false_positive", "mitigated"].includes(value);
      ownerField.hidden = untilField.hidden = value !== "accepted_risk";
      sameField.hidden = value !== "duplicate";
      note.textContent = {
        mitigated: "Kotidam counts a fix as confirmed only when a later scan it runs itself no longer reports this.",
        accepted_risk: "An accepted risk is not a fix. It stays listed as accepted and comes back when it ends.",
        false_positive: "If the file changes later, Kotidam will ask you to look again.",
      }[value] || "";
    };
    choice.addEventListener("change", sync);
    sync();
    return h("div", {},
      field("Your decision", choice), field("Why?", reason), proofField, ownerField, untilField, sameField, note,
      h("div", { class: "row" },
        h("button", { type: "button", class: "primary", onclick: () => act(() =>
          api.put(`${base}/findings/${f.id}/review`, {
            state: choice.value, rationale: reason.value, evidence: proof.value, owner: owner.value,
            expires_on: until.value || null,
            duplicate_of: choice.value === "duplicate" ? (same.value || null) : null,
            carry_decision: carry.checked })) }, "Save decision"),
        f.review.state !== "open" ? h("button", { type: "button",
          onclick: () => act(() => api.del(`${base}/findings/${f.id}/review`)) }, "Withdraw decision") : null));
  }

  function panel(f, view) {
    const linkNote = f.requirements.length || f.suggested_requirements.length
      ? h("p", { class: "muted" }, "A link is a pointer for your review. It does not mark the requirement as met or not met; if you had marked it met, its evidence is flagged for another look.") : null;
    return h("div", {},
      h("h3", {}, "The code"), codeBlock(view.code),
      h("h3", {}, "How to fix this kind of problem"), fixNotes(view.how_to_fix),
      view.guidance.map((g) => h("p", {}, h("span", { class: "cite" }, g.citation), " ", g.summary, " ", g.how)),
      h("h3", {}, "Related requirements"),
      f.requirements.map((r) => h("div", { class: "found" },
        h("button", { type: "button", "aria-label": `Remove link to ${citation(r.id)}`,
          onclick: () => act(() => api.del(`${base}/findings/${f.id}/requirements/${encodeURIComponent(r.id)}`)) }, "Unlink"),
        h("div", {}, h("span", { class: "cite" }, citation(r.id)), " ", r.text))),
      f.suggested_requirements.map((r) => h("div", { class: "found" },
        h("button", { type: "button", "aria-label": `Link to ${citation(r.id)}`,
          onclick: () => act(() => api.post(`${base}/findings/${f.id}/requirements`, { requirement: r.id })) }, "Link"),
        h("div", {}, h("span", { class: "muted" }, "Possibly related: "), h("span", { class: "cite" }, citation(r.id)), " ", r.text))),
      linkNote || h("p", { class: "muted" }, "Kotidam has no suggestion for this finding."),
      h("h3", {}, "What the scanner saw"),
      h("p", { class: "muted" }, view.severity_note),
      view.observations.map((o) => h("div", { class: "muted" },
        `${o.seen_at.slice(0, 10)} · ${o.kind === "import" ? "imported" : "run by Kotidam"} · ${o.tool} ${o.tool_version} · rated ${SEVERITY[o.severity].toLowerCase()}${o.line ? ` · line ${o.line}` : ""}`)),
      view.limits.length ? h("details", { class: "plain", ...keepOpen(`limits:${f.id}`) }, h("summary", {}, "Limits of the latest scan"),
        view.limits.map((text) => h("p", {}, text))) : null,
      ai ? h("div", {},
        h("h3", {}, "AI explanation"),
        view.explanation
          ? h("div", { class: "answer" },
            h("p", { class: "muted" }, `Written by the local model ${view.explanation.model}. Unchecked, and it may be wrong. If it sounds sure about whether this finding is real, do not rely on that: the decision below is yours, and nothing here changes it.`),
            h("p", {}, view.explanation.summary),
            view.explanation.checks.length ? h("ul", {}, view.explanation.checks.map((c) => h("li", {}, c))) : null)
          : null,
        h("button", { type: "button", onclick: async (event) => {
          event.target.disabled = true;
          event.target.textContent = "Asking the local model…";
          try {
            const result = await api.post(`${base}/findings/${f.id}/explain`);
            if (result.notice) status.replaceChildren(h("p", { class: "notice" }, result.notice));
            await load(); render();
          } catch (error) { status.replaceChildren(fail(error)); render(); }
        } }, view.explanation ? "Ask again" : "Ask the local model to explain this finding")) : null,
      h("h3", {}, "Decide"), decisionForm(f, view),
      view.history.length ? h("details", { class: "plain", ...keepOpen(`history:${f.id}`) }, h("summary", {}, `Earlier decisions (${view.history.length})`),
        view.history.map((entry) => h("p", {}, `${entry.at.slice(0, 10)} · ${REVIEW[entry.state]}${entry.cause === "decided" ? "" : ` (${entry.cause})`}${entry.rationale ? ` · ${entry.rationale}` : ""}`))) : null);
  }

  function findingRow(f) {
    const where = f.kind === "dependency"
      ? `${f.package} ${f.package_version}${f.fixed_version ? ` · fixed in ${f.fixed_version}` : " · no fixed version listed"}`
      : `${f.path || "no location given"}${f.line ? `, line ${f.line}` : ""}`;
    const ids = [f.cve, f.cwe, f.rule_id !== f.cve ? f.rule_id : null].filter(Boolean).join(" · ");
    const r = f.review;
    const view = panels.get(f.id);
    const decided = r.state === "open" ? null : h("p", {},
      h("b", {}, `${r.label}. `), r.rationale,
      r.evidence ? ` Checked: ${r.evidence}` : "",
      r.owner ? ` Accepted by ${r.owner} until ${r.expires_on}.` : "",
      r.state === "mitigated" ? (r.fix_confirmed ? " A later scan no longer reports it." : " Not yet confirmed by a later scan.") : "");
    return h("details", { class: "card", ...keepOpen(f.id) },
      h("summary", {},
        h("span", { class: `tag severity-${f.severity}` }, SEVERITY[f.severity]),
        h("span", { class: `tag review-${r.state}` }, r.label),
        r.attention.length ? h("span", { class: "tag stale" }, "Look again") : null,
        f.title,
        h("div", { class: "muted" }, `${KIND[f.kind]} · ${where}`)),
      h("p", {}, f.message),
      h("p", { class: "muted" }, `Reported by ${f.tool}. ${ids}`),
      f.kind === "dependency" && f.path ? h("p", { class: "muted" }, `Named in ${f.path}${f.line ? `, line ${f.line}` : ""}.`) : null,
      f.state === "not_seen" ? h("p", { class: "notice" }, "The latest finished scan by this tool no longer reports this. Confirm the fix yourself before relying on that.") : null,
      r.attention.map((text) => h("p", { class: "notice warn" }, text)),
      decided,
      view ? panel(f, view)
        : h("button", { type: "button", onclick: () => openPanel(f) }, "Look into this finding"));
  }

  async function exportAs(format) {
    const text = await api.text(`${base}/findings/export?format=${format}`);
    download(`kotidam-findings.${format === "sarif" ? "sarif" : "json"}`, text, "application/json");
  }

  function render() {
    stopWatching();
    const scrolled = drawn ? window.scrollY : 0;
    const present = findings.filter((f) => f.state === "present");
    const todo = present.filter((f) => !f.review.settled);
    const settled = present.filter((f) => f.review.settled);
    const gone = findings.filter((f) => f.state === "not_seen");
    show(
      h("p", {}, h("a", { href: `#/p/${projectId}` }, `← ${project.name}`)),
      h("h1", {}, "Checks on your code"),
      h("div", { class: "next" }, h("b", {}, "Your next step: "), data.summary.next_step.text),
      h("p", { class: "muted" }, "A scanner finds some kinds of problem and misses others. Findings are leads to look into, and a scan with no findings is not proof that the code is secure."),
      folderCard(), toolsCard(), importCard(), status,
      h("h2", {}, "Scans"),
      data.scans.length ? h("div", { class: "card" }, data.scans.map(scanRow)) : h("p", { class: "muted" }, "No scans yet."),
      h("h2", {}, `Findings (${present.length})`),
      present.length
        ? h("p", { class: "muted" }, `${todo.length} to decide or still to fix · ${settled.length} decided. A scanner reports; you decide. Nothing is ever decided for you.`)
        : h("p", { class: "muted" }, data.scans.length ? "No findings are currently reported. See the limits of each scan above." : "Nothing to show until a scan has finished."),
      todo.map(findingRow),
      settled.length ? h("details", keepOpen("settled"), h("summary", {}, `Decided (${settled.length})`), settled.map(findingRow)) : null,
      gone.length ? h("details", keepOpen("gone"), h("summary", {}, `No longer reported (${gone.length})`), gone.map(findingRow)) : null,
      h("h2", {}, "Third-party parts"),
      inventory.components.length
        ? h("div", { class: "card" },
          h("p", { class: "muted" }, `${plural(inventory.components.length, "part")}, as listed ${when(inventory.scan)}. This is a list of what your project uses, not a list of problems.`),
          h("table", {}, h("thead", {}, h("tr", {}, ["Name", "Version", "Licence"].map((t) => h("th", { scope: "col" }, t)))),
            h("tbody", {}, inventory.components.map((c) => h("tr", {}, h("td", {}, c.name), h("td", {}, c.version || "not stated"), h("td", {}, c.licences || "not stated"))))))
        : h("p", { class: "muted" }, "No list yet. Run “List of third-party parts” or import a CycloneDX file."),
      h("h2", {}, "Export"),
      h("div", { class: "row" },
        h("button", { type: "button", onclick: () => exportAs("json").catch((e) => status.replaceChildren(fail(e))) }, "Download report as JSON"),
        h("button", { type: "button", onclick: () => exportAs("sarif").catch((e) => status.replaceChildren(fail(e))) }, "Download findings as SARIF")),
    );
    window.scrollTo(0, scrolled);
    drawn = true;
    if (data.scans.some((scan) => scan.status === "running")) {
      const tick = async () => {
        if (location.hash !== here) return;
        // Do not redraw the page under someone who is typing a decision.
        const active = document.activeElement;
        if (active && /^(INPUT|TEXTAREA|SELECT)$/.test(active.tagName) && active.type !== "file") {
          timer = setTimeout(tick, 1500);
          return;
        }
        try { await load(); render(); } catch (error) { status.replaceChildren(fail(error)); }
      };
      timer = setTimeout(tick, 1500);
    }
  }

  await load();
  render();
}

export function closeChecks() {
  stopWatching();
}
