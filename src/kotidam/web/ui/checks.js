// Checks on your code: run an approved scanner, or import results from one you already use.
import { api } from "/ui/api.js";
import { citation, download, fail, field, h, show } from "/ui/dom.js";

const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const SEVERITY = { critical: "Critical", high: "High", medium: "Medium", low: "Low",
  info: "For information", unknown: "Not rated" };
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
  let drawn = false;
  const keepOpen = (key) => ({ open: opened.has(key),
    ontoggle: (event) => { if (event.target.open) opened.add(key); else opened.delete(key); } });

  async function load() {
    [project, data, findings, inventory] = await Promise.all([
      api.get(base), api.get(`${base}/checks`), api.get(`${base}/findings`),
      api.get(`${base}/inventory`)]);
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

  function findingRow(f) {
    const where = f.kind === "dependency"
      ? `${f.package} ${f.package_version}${f.fixed_version ? ` · fixed in ${f.fixed_version}` : " · no fixed version listed"}`
      : `${f.path || "no location given"}${f.line ? `, line ${f.line}` : ""}`;
    const ids = [f.cve, f.cwe, f.rule_id !== f.cve ? f.rule_id : null].filter(Boolean).join(" · ");
    return h("details", { class: "card", ...keepOpen(f.id) },
      h("summary", {},
        h("span", { class: `tag severity-${f.severity}` }, SEVERITY[f.severity]), f.title,
        h("div", { class: "muted" }, `${KIND[f.kind]} · ${where}`)),
      h("p", {}, f.message),
      h("p", { class: "muted" }, `Reported by ${f.tool}. ${ids}`),
      f.kind === "dependency" && f.path ? h("p", { class: "muted" }, `Named in ${f.path}${f.line ? `, line ${f.line}` : ""}.`) : null,
      f.state === "not_seen" ? h("p", { class: "notice" }, "The latest finished scan by this tool no longer reports this. Confirm the fix yourself before relying on that.") : null,
      f.requirements.map((r) => h("div", { class: "found" },
        h("button", { type: "button", "aria-label": `Remove link to ${citation(r.id)}`,
          onclick: () => act(() => api.del(`${base}/findings/${f.id}/requirements/${encodeURIComponent(r.id)}`)) }, "Unlink"),
        h("div", {}, h("span", { class: "cite" }, citation(r.id)), " ", r.text))),
      f.suggested_requirements.map((r) => h("div", { class: "found" },
        h("button", { type: "button", "aria-label": `Link to ${citation(r.id)}`,
          onclick: () => act(() => api.post(`${base}/findings/${f.id}/requirements`, { requirement: r.id })) }, "Link"),
        h("div", {}, h("span", { class: "muted" }, "Possibly related: "), h("span", { class: "cite" }, citation(r.id)), " ", r.text))),
      f.requirements.length || f.suggested_requirements.length
        ? h("p", { class: "muted" }, "A link is a pointer for your review. It does not mark the requirement as met or not met; if you had marked it met, its evidence is flagged for another look.")
        : null);
  }

  async function exportAs(format) {
    const text = await api.text(`${base}/findings/export?format=${format}`);
    download(`kotidam-findings.${format === "sarif" ? "sarif" : "json"}`, text, "application/json");
  }

  function render() {
    stopWatching();
    const scrolled = drawn ? window.scrollY : 0;
    const present = findings.filter((f) => f.state === "present");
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
      present.length ? present.map(findingRow)
        : h("p", { class: "muted" }, data.scans.length ? "No findings are currently reported. See the limits of each scan above." : "Nothing to show until a scan has finished."),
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
      timer = setTimeout(async () => {
        if (location.hash !== here) return;
        try { await load(); render(); } catch (error) { status.replaceChildren(fail(error)); }
      }, 1500);
    }
  }

  await load();
  render();
}

export function closeChecks() {
  stopWatching();
}
