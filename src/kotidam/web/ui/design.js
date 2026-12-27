// Design diagrams and threat review. Words are kept plain: "part", "data flow", "trust boundary".
import { api } from "/ui/api.js";
import { citation, download, fail, field, h, s, select, show } from "/ui/dom.js";
import { projectFrame, setTitle } from "/ui/shell.js";

const KINDS = [
  ["person", "Person", "Someone who uses the application"],
  ["process", "Service", "Software you run: a web app, an API, a worker"],
  ["store", "Data store", "A database, file storage, queue or cache"],
  ["external", "Outside service", "Something run by another company"],
  ["ai_model", "AI model", "A language model or other AI component"],
];
const KIND_NAME = Object.fromEntries(KINDS.map(([value, name]) => [value, name]));
const TRI = [["unknown", "Not sure yet"], ["yes", "Yes"], ["no", "No"]];
const DECISIONS = {
  open: "Not decided yet",
  mitigate: "We will reduce this risk",
  accept: "We accept this risk",
  not_relevant: "This does not apply here",
};
const METHODS = [
  ["automated_test", "An automated test"],
  ["manual_review", "A person reviews it"],
  ["evidence_collection", "Collect a record as proof"],
];
const LEVELS = [["", "Choose…"], ["low", "Low"], ["medium", "Medium"], ["high", "High"]];
const SOURCES = { rule: "", ai: "AI suggestion · unchecked", user: "Added by you" };
const W = 150;
const H = 56;

function newId(prefix, taken) {
  for (;;) {
    const id = `${prefix}-${Math.random().toString(36).slice(2, 8)}`;
    if (!taken.has(id)) return id;
  }
}

// The design page that is open, if any: lets the router ask before unsaved work is lost.
let active = null;

export function closeDesign() {
  if (active) active.dispose();
  active = null;
}

// Called by the router before it shows another page. False means "stay where you are".
export function leaveDesign() {
  if (!active) return true;
  if (location.hash === active.hash) return false;
  if (active.isDirty() && !window.confirm("You have unsaved changes to the diagram. Leave without saving them?")) {
    history.replaceState(null, "", active.hash);
    return false;
  }
  closeDesign();
  return true;
}

function plural(n, word) {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

// ---- the list of designs on a project page ---------------------------------------------

export async function designsPanel(projectId) {
  const [designs, meta] = await Promise.all([
    api.get(`/api/projects/${projectId}/designs`), api.get("/api/design-templates")]);
  const status = h("p", { role: "status" });
  const open = (design) => { location.hash = `#/p/${projectId}/d/${design.id}`; };
  const create = async (body) => {
    try { open(await api.post(`/api/projects/${projectId}/designs`, body)); }
    catch (error) { status.replaceChildren(fail(error)); }
  };
  const picker = h("input", { type: "file", accept: "application/json,.json", hidden: true,
    onchange: async (event) => {
      const file = event.target.files[0];
      if (!file) return;
      try {
        const result = await api.post(`/api/projects/${projectId}/designs/import`, await file.text());
        open(result.design);
      } catch (error) { status.replaceChildren(fail(error)); }
    } });
  return h("section", {},
    h("h1", {}, "Design and threats"),
    h("p", { class: "lead" }, "Draw how your application fits together. Kotidam points out what could go wrong and which requirements help."),
    designs.map((d) => h("a", { class: "card link-card", href: `#/p/${projectId}/d/${d.id}` },
      h("b", {}, d.name),
      h("div", { class: "muted" },
        `${plural(d.threats, "threat")} · ${d.open_threats} to review`,
        d.stale_threats ? ` · ${d.stale_threats} need another look` : ""))),
    h("div", { class: "card" },
      h("p", {}, h("b", {}, designs.length ? "Add another design" : "Start from the closest match, then change it")),
      h("div", { class: "starters" },
        meta.templates.map((t) => h("button", { type: "button", class: "starter",
          onclick: () => create({ name: t.title, template: t.id }) },
          h("b", {}, t.title), h("span", { class: "muted" }, t.summary)))),
      h("div", { class: "row" },
        h("button", { type: "button", onclick: () => create({ name: "My design" }) }, "Start with an empty page"),
        h("button", { type: "button", onclick: () => picker.click() }, "Open a Kotidam design file"),
        picker)),
    status);
}

// ---- one design ----------------------------------------------------------------------

export async function designPage(projectId, designId) {
  const base = `/api/projects/${projectId}`;
  const view = { selected: null, threat: null, filter: "review", message: null, compare: null };
  let design;
  let project;
  let graph;
  let threats;
  let meta;
  let ai;
  let dirty = false;
  let drag = null;
  let saved = "";      // the diagram as last saved, as text
  let last = "";       // the diagram at the latest undo step
  let lastGroup = null;
  let undone = [];
  let redone = [];
  const svg = s("svg", { class: "diagram", role: "group", "aria-label": "Design diagram" });
  const editorBox = h("div", { class: "card editor" });
  const saveBar = h("div", { class: "row savebar" });

  async function load() {
    [design, threats, project] = await Promise.all([
      api.get(`${base}/designs/${designId}`), api.get(`${base}/designs/${designId}/threats`),
      api.get(base)]);
    setTitle(`${design.name} · ${project.name}`);
    graph = structuredClone(design.graph);
    saved = JSON.stringify(graph);
    last = saved;
    lastGroup = null;
    undone = [];
    redone = [];
    dirty = false;
  }

  const part = (id) => graph.elements.find((e) => e.id === id);
  const crosses = (f) => (part(f.source).boundary || null) !== (part(f.target).boundary || null);
  const selectedItem = () => {
    if (!view.selected) return null;
    const list = { element: graph.elements, flow: graph.flows, boundary: graph.boundaries }[view.selected.kind];
    return list.find((item) => item.id === view.selected.id) || null;
  };

  // Record a change. Changes in the same group (typing in one box, nudging one part) are one undo step.
  function touch(group) {
    const now = JSON.stringify(graph);
    if (now === last) return;
    if (!group || group !== lastGroup) {
      undone.push(last);
      if (undone.length > 100) undone.shift();
    }
    redone = [];
    last = now;
    lastGroup = group || null;
    dirty = now !== saved;
    drawSaveBar();
  }

  function step(from, to) {
    if (!from.length) return;
    to.push(last);
    last = from.pop();
    lastGroup = null;
    graph = JSON.parse(last);
    dirty = last !== saved;
    if (!selectedItem()) view.selected = null;
    draw();
    drawEditor();
    drawSaveBar();
  }
  const undo = () => step(undone, redone);
  const redo = () => step(redone, undone);

  // Arrange parts left to right in the order data reaches them, one band per trust boundary.
  function tidy() {
    if (!graph.elements.length) return;
    const depth = new Map();
    const incoming = new Set(graph.flows.map((f) => f.target));
    let roots = graph.elements.filter((e) => e.type === "person");
    if (!roots.length) roots = graph.elements.filter((e) => !incoming.has(e.id));
    if (!roots.length) roots = [graph.elements[0]];
    let frontier = roots.map((e) => e.id);
    frontier.forEach((id) => depth.set(id, 0));
    for (const directed of [true, false]) {
      while (frontier.length) {
        const next = [];
        for (const id of frontier) {
          for (const f of graph.flows) {
            const to = f.source === id ? f.target : !directed && f.target === id ? f.source : null;
            if (to && !depth.has(to)) { depth.set(to, depth.get(id) + 1); next.push(to); }
          }
        }
        frontier = next;
      }
      frontier = [...depth.keys()];
    }
    for (const e of graph.elements) if (!depth.has(e.id)) depth.set(e.id, 0);
    const bands = [...graph.boundaries.map((b) => b.id), null]
      .map((id) => graph.elements.filter((e) => (e.boundary || null) === id))
      .filter((members) => members.length)
      .sort((a, b) => Math.min(...a.map((e) => depth.get(e.id))) - Math.min(...b.map((e) => depth.get(e.id))));
    let top = 50;
    for (const members of bands) {
      const rows = new Map();
      members.sort((a, b) => a.y - b.y || a.x - b.x);
      for (const e of members) {
        const row = rows.get(depth.get(e.id)) || 0;
        rows.set(depth.get(e.id), row + 1);
        e.x = Math.min(3800, 40 + depth.get(e.id) * 310);
        e.y = Math.min(3800, top + row * 100);
      }
      top += Math.max(...rows.values()) * 100 + 60;
    }
    touch();
    draw();
  }

  function choose(kind, id, keepFocus) {
    view.selected = kind ? { kind, id } : null;
    draw();
    drawEditor();
    if (keepFocus) svg.querySelector(`[data-id="${CSS.escape(id)}"]`)?.focus();
  }

  // -- drawing --

  function edgePoint(from, to) {
    // Where the line from one box centre to another leaves the first box.
    const dx = to.x - from.x;
    const dy = to.y - from.y;
    if (!dx && !dy) return from;
    const scale = Math.min(Math.abs((W / 2 + 4) / (dx || 1e-9)), Math.abs((H / 2 + 4) / (dy || 1e-9)));
    return { x: from.x + dx * scale, y: from.y + dy * scale };
  }

  function draw() {
    const maxX = Math.max(760, ...graph.elements.map((e) => e.x + W + 60));
    const maxY = Math.max(360, ...graph.elements.map((e) => e.y + H + 60));
    svg.setAttribute("viewBox", `0 0 ${maxX} ${maxY}`);
    const isSelected = (kind, id) => view.selected && view.selected.kind === kind && view.selected.id === id;
    const nodes = [
      s("defs", {}, s("marker", { id: "arrow", viewBox: "0 0 10 10", refX: 9, refY: 5,
        markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" },
        s("path", { d: "M0 0 L10 5 L0 10 z", class: "arrowhead" }))),
    ];
    for (const b of graph.boundaries) {
      const members = graph.elements.filter((e) => e.boundary === b.id);
      if (!members.length) continue;
      const x = Math.max(2, Math.min(...members.map((e) => e.x)) - 22);
      const y = Math.max(2, Math.min(...members.map((e) => e.y)) - 34);
      const right = Math.max(...members.map((e) => e.x + W)) + 22;
      const bottom = Math.max(...members.map((e) => e.y + H)) + 22;
      nodes.push(s("g", { class: `boundary${isSelected("boundary", b.id) ? " selected" : ""}`,
        "data-id": b.id, tabindex: 0, role: "button", "aria-label": `Trust boundary: ${b.name}`,
        onclick: () => choose("boundary", b.id, true),
        onkeydown: (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); choose("boundary", b.id, true); } } },
        s("rect", { x, y, width: right - x, height: bottom - y, rx: 10 }),
        s("text", { x: x + 10, y: y + 17 }, b.name)));
    }
    for (const f of graph.flows) {
      const a = part(f.source);
      const b = part(f.target);
      let from = { x: a.x + W / 2, y: a.y + H / 2 };
      let to = { x: b.x + W / 2, y: b.y + H / 2 };
      const length = Math.hypot(to.x - from.x, to.y - from.y) || 1;
      // Shift sideways so a flow and its reply do not sit on top of each other.
      const ox = (-(to.y - from.y) / length) * 9;
      const oy = ((to.x - from.x) / length) * 9;
      const start = edgePoint(from, to);
      const end = edgePoint(to, from);
      from = { x: start.x + ox, y: start.y + oy };
      to = { x: end.x + ox, y: end.y + oy };
      const risky = crosses(f) && f.encrypted !== "yes";
      nodes.push(s("g", { class: `flow${isSelected("flow", f.id) ? " selected" : ""}${risky ? " risky" : ""}`,
        "data-id": f.id, tabindex: 0, role: "button",
        "aria-label": `Data flow: ${f.name}, from ${a.name} to ${b.name}`,
        onclick: () => choose("flow", f.id, true),
        onkeydown: (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); choose("flow", f.id, true); } } },
        s("line", { x1: from.x, y1: from.y, x2: to.x, y2: to.y, class: "hit" }),
        s("line", { x1: from.x, y1: from.y, x2: to.x, y2: to.y, "marker-end": "url(#arrow)" }),
        s("text", { x: (from.x + to.x) / 2 + ox, y: (from.y + to.y) / 2 + oy * 1.6 + 4, "text-anchor": "middle" }, f.name)));
    }
    for (const e of graph.elements) {
      const label = e.name.length > 20 ? `${e.name.slice(0, 19)}…` : e.name;
      nodes.push(s("g", { class: `part ${e.type}${isSelected("element", e.id) ? " selected" : ""}`,
        "data-id": e.id, tabindex: 0, role: "button", transform: `translate(${e.x} ${e.y})`,
        // The spoken name starts with the words drawn on the part, so voice control can find it.
        "aria-label": `${label} ${KIND_NAME[e.type]}.${label === e.name ? "" : ` Full name: ${e.name}.`} Arrow keys move it.`,
        onpointerdown: (event) => {
          const point = toDiagram(event);
          drag = { id: e.id, dx: point.x - e.x, dy: point.y - e.y, moved: false };
          svg.setPointerCapture(event.pointerId);
          if (!isSelected("element", e.id)) choose("element", e.id);
        },
        onkeydown: (event) => {
          const step = { ArrowLeft: [-20, 0], ArrowRight: [20, 0], ArrowUp: [0, -20], ArrowDown: [0, 20] }[event.key];
          if (step) {
            event.preventDefault();
            e.x = Math.min(3800, Math.max(0, e.x + step[0]));
            e.y = Math.min(3800, Math.max(0, e.y + step[1]));
            touch(`move:${e.id}`);
            draw();
            svg.querySelector(`[data-id="${CSS.escape(e.id)}"]`)?.focus();
          } else if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            choose("element", e.id, true);
          }
        } },
        s("rect", { width: W, height: H, rx: e.type === "store" ? 2 : e.type === "person" ? 28 : 10 }),
        s("text", { x: W / 2, y: 24, "text-anchor": "middle", class: "name" }, label),
        " ",
        s("text", { x: W / 2, y: 42, "text-anchor": "middle", class: "kind" }, KIND_NAME[e.type])));
    }
    if (!graph.elements.length) {
      nodes.push(s("text", { x: 380, y: 180, "text-anchor": "middle", class: "empty" },
        "Nothing here yet. Use “Add a part” below to begin."));
    }
    svg.replaceChildren(...nodes);
  }

  function toDiagram(event) {
    const point = new DOMPoint(event.clientX, event.clientY).matrixTransform(svg.getScreenCTM().inverse());
    return { x: point.x, y: point.y };
  }

  svg.addEventListener("pointermove", (event) => {
    if (!drag) return;
    const e = part(drag.id);
    const point = toDiagram(event);
    const x = Math.min(3800, Math.max(0, Math.round((point.x - drag.dx) / 10) * 10));
    const y = Math.min(3800, Math.max(0, Math.round((point.y - drag.dy) / 10) * 10));
    if (x === e.x && y === e.y) return;
    e.x = x;
    e.y = y;
    drag.moved = true;
    draw();
  });
  const endDrag = () => {
    if (drag && drag.moved) touch();
    drag = null;
  };
  svg.addEventListener("pointerup", endDrag);
  svg.addEventListener("pointercancel", endDrag);

  // -- editing --

  function text(item, key, max, redraw) {
    return h("input", { type: "text", maxlength: max, value: item[key] || "",
      oninput: (event) => { item[key] = event.target.value; touch(`text:${item.id}:${key}`); if (redraw) draw(); } });
  }

  function tri(item, key) {
    return select(TRI, item[key], { onchange: (event) => { item[key] = event.target.value; touch(); draw(); } });
  }

  function remove(kind, id) {
    if (kind === "element") {
      graph.flows = graph.flows.filter((f) => f.source !== id && f.target !== id);
      graph.elements = graph.elements.filter((e) => e.id !== id);
    } else if (kind === "flow") {
      graph.flows = graph.flows.filter((f) => f.id !== id);
    } else {
      graph.boundaries = graph.boundaries.filter((b) => b.id !== id);
      for (const e of graph.elements) if (e.boundary === id) e.boundary = null;
    }
    touch();
    choose(null);
  }

  function addPart(type) {
    const id = newId("part", new Set(graph.elements.map((e) => e.id)));
    const n = graph.elements.length;
    graph.elements.push({ id, type, name: `New ${KIND_NAME[type].toLowerCase()}`, description: "",
      boundary: null, sensitive: "unknown", multi_tenant: "unknown", can_act: "unknown",
      x: 40 + (n % 4) * 190, y: Math.min(3800, n ? Math.max(...graph.elements.map((e) => e.y)) + 110 : 40) });
    touch();
    choose("element", id);
  }

  function addFlow() {
    const source = view.selected && view.selected.kind === "element" ? view.selected.id : graph.elements[0].id;
    const target = graph.elements.find((e) => e.id !== source).id;
    const id = newId("flow", new Set(graph.flows.map((f) => f.id)));
    graph.flows.push({ id, source, target, name: "Data", description: "",
      encrypted: "unknown", authenticated: "unknown", sensitive: "unknown" });
    touch();
    choose("flow", id);
  }

  function addBoundary() {
    const id = newId("area", new Set(graph.boundaries.map((b) => b.id)));
    graph.boundaries.push({ id, name: "New trust boundary", description: "" });
    touch();
    choose("boundary", id);
  }

  function drawEditor() {
    const item = selectedItem();
    const adders = h("div", {},
      h("p", {}, h("b", {}, "Add to the diagram")),
      h("div", { class: "row" },
        KINDS.map(([value, name, help]) => h("button", { type: "button", title: help, onclick: () => addPart(value) }, `+ ${name}`))),
      h("div", { class: "row gap-top" },
        h("button", { type: "button", disabled: graph.elements.length < 2, onclick: addFlow }, "+ Data flow"),
        h("button", { type: "button", onclick: addBoundary }, "+ Trust boundary")),
      graph.boundaries.length ? h("p", { class: "help gap-top" }, "Trust boundaries: ",
        graph.boundaries.map((b) => h("button", { type: "button", class: "linkish", onclick: () => choose("boundary", b.id) }, b.name))) : null);
    if (!item) {
      editorBox.replaceChildren(
        h("p", { class: "muted" }, "Select a part or an arrow to change it. Drag parts to arrange them."), adders);
      return;
    }
    const kind = view.selected.kind;
    let fields;
    if (kind === "element") {
      fields = [
        h("h3", {}, KIND_NAME[item.type]),
        field("Name", text(item, "name", 80, true)),
        field("What kind of thing is it?", select(KINDS.map(([value, name]) => [value, name]), item.type,
          { onchange: (event) => { item.type = event.target.value; touch(); draw(); drawEditor(); } })),
        field("Trust boundary", select([["", "None"], ...graph.boundaries.map((b) => [b.id, b.name])], item.boundary || "",
          { onchange: (event) => { item.boundary = event.target.value || null; touch(); draw(); } }),
          "The group of things it shares the same level of trust with."),
        item.type === "person" || item.type === "external" ? null
          : field("Does it handle or hold sensitive data?", tri(item, "sensitive"), "Personal, financial, health or secret information."),
        item.type === "process" || item.type === "store"
          ? field("Is it shared by several separate customers?", tri(item, "multi_tenant")) : null,
        item.type === "ai_model"
          ? field("Can it take actions, such as calling tools or other systems?", tri(item, "can_act")) : null,
        field("Notes", text(item, "description", 400)),
      ];
    } else if (kind === "flow") {
      const parts = graph.elements.map((e) => [e.id, e.name]);
      const end = (key) => select(parts, item[key], { onchange: (event) => {
        const other = key === "source" ? "target" : "source";
        if (event.target.value === item[other]) { event.target.value = item[key]; return; }
        item[key] = event.target.value; touch(); draw();
      } });
      fields = [
        h("h3", {}, "Data flow"),
        field("What is sent?", text(item, "name", 80, true)),
        field("From", end("source")),
        field("To", end("target")),
        field("Is it encrypted on the way?", tri(item, "encrypted")),
        field("Does the receiver check who is sending?", tri(item, "authenticated")),
        field("Does it carry sensitive data?", tri(item, "sensitive")),
        field("Notes", text(item, "description", 400)),
      ];
    } else {
      fields = [
        h("h3", {}, "Trust boundary"),
        h("p", { class: "help" }, "Put parts inside it by choosing it as their trust boundary."),
        field("Name", text(item, "name", 80, true)),
        field("Notes", text(item, "description", 400)),
      ];
    }
    editorBox.replaceChildren(...fields.filter(Boolean),
      h("div", { class: "row gap-top" },
        h("button", { type: "button", onclick: () => choose(null) }, "Done"),
        h("button", { type: "button", class: "danger", onclick: () => remove(kind, item.id) }, "Remove from diagram")),
      h("hr", {}), adders);
  }

  function describeChanges(c) {
    const bits = [];
    if (c.suggested) bits.push(`${plural(c.suggested, "new threat")} suggested`);
    if (c.withdrawn) bits.push(`${plural(c.withdrawn, "suggestion")} no longer applies`);
    if (c.reviews_made_stale) bits.push(`${plural(c.reviews_made_stale, "earlier decision")} ${c.reviews_made_stale === 1 ? "needs" : "need"} another look`);
    if (c.evidence_made_stale) bits.push(`evidence for ${plural(c.evidence_made_stale, "requirement")} marked out of date`);
    return bits.length ? `Saved. ${bits.join("; ")}.` : "Saved. Nothing else was affected.";
  }

  async function save() {
    try {
      const saved = await api.put(`${base}/designs/${designId}`, { graph });
      const keep = view.selected;
      await load();
      view.selected = keep;
      if (!selectedItem()) view.selected = null;
      view.message = describeChanges(saved.changes);
      render();
    } catch (error) {
      saveBar.append(fail(new Error(`Could not save: ${error.message}`)));
    }
  }

  function drawSaveBar() {
    saveBar.replaceChildren(
      h("button", { type: "button", class: dirty ? "primary" : "", disabled: !dirty, onclick: save }, "Save diagram"),
      h("button", { type: "button", disabled: !undone.length, title: "Ctrl+Z", onclick: undo }, "Undo"),
      h("button", { type: "button", disabled: !redone.length, title: "Ctrl+Shift+Z", onclick: redo }, "Redo"),
      h("button", { type: "button", disabled: !graph.elements.length, title: "Arrange the parts automatically", onclick: tidy }, "Tidy up"),
      h("span", { class: dirty ? "unsaved" : "muted", role: "status" },
        dirty ? "Unsaved changes. Threats update when you save." : "All changes saved."));
  }

  // -- threats --

  function groups() {
    return {
      look: threats.filter((t) => t.stale),
      review: threats.filter((t) => !t.stale && t.disposition === "open"),
      decided: threats.filter((t) => !t.stale && t.disposition !== "open"),
      all: threats,
    };
  }

  function threatRow(t) {
    return h("button", { class: "req", type: "button", onclick: () => { view.threat = t.id; render(); } },
      t.stale ? h("span", { class: "tag stale" }, "Needs another look") : null,
      h("span", { class: `tag decision-${t.disposition}` }, DECISIONS[t.disposition]),
      t.risk ? h("span", { class: "tag" }, `Risk: ${t.risk}`) : null,
      SOURCES[t.source] ? h("span", { class: "tag" }, SOURCES[t.source]) : null,
      h("div", {}, t.title),
      h("div", { class: "help" }, `${t.category_label} · about ${t.target_name}`));
  }

  function ownThreatForm(status) {
    const targets = [
      ...graph.elements.map((e) => [`element:${e.id}`, e.name]),
      ...graph.flows.map((f) => [`flow:${f.id}`, `Flow: ${f.name}`])];
    if (!targets.length || dirty) return null;
    const about = select(targets, targets[0][0]);
    const kind = select(Object.entries(meta.categories), "tampering");
    const title = h("input", { type: "text", maxlength: 160 });
    const description = h("textarea", { maxlength: 800 });
    return h("details", { class: "card" },
      h("summary", {}, "Add a threat of your own"),
      field("What is it about?", about),
      field("What kind of problem is it?", kind),
      field("In one sentence, what could go wrong?", title),
      field("More detail (optional)", description),
      h("div", { class: "row gap-top" }, h("button", { type: "button", class: "primary", onclick: async () => {
        const [target_kind, target_id] = about.value.split(":");
        try {
          await api.post(`${base}/designs/${designId}/threats`, { category: kind.value,
            title: title.value, description: description.value, target_kind, target_id });
          await load(); view.filter = "review"; render();
        } catch (error) { status.replaceChildren(fail(error)); }
      } }, "Add threat")));
  }

  function threatPage(t) {
    const status = h("p", { role: "status" });
    const act = async (action) => {
      try { await action(); await load(); render(); }
      catch (error) { status.replaceChildren(fail(error)); }
    };
    const decision = select(Object.entries(DECISIONS), t.disposition);
    const reason = h("textarea", { maxlength: 4000 }, t.rationale);
    const owner = h("input", { type: "text", maxlength: 80, value: t.owner });
    const likelihood = select(LEVELS, t.likelihood || "");
    const impact = select(LEVELS, t.impact || "");
    const risk = h("div", { class: "risk-fields" },
      field("Who owns this?", owner, "A person or a team."),
      field("How likely is it?", likelihood),
      field("How bad would it be?", impact));
    const reasonField = field("Why?", reason, "A sentence someone else could understand later.");
    const sync = () => {
      risk.hidden = !["mitigate", "accept"].includes(decision.value);
      reasonField.hidden = decision.value === "open";
    };
    decision.addEventListener("change", sync);
    sync();

    const query = h("input", { type: "text", maxlength: 200, placeholder: "for example: password length" });
    const results = h("div", {});
    const link = (id) => act(() => api.post(`${base}/threats/${t.id}/requirements`, { requirement: id }));
    const find = async () => {
      try {
        const found = await api.get(`/api/search?q=${encodeURIComponent(query.value)}`);
        results.replaceChildren(...(found.length ? found.slice(0, 8).map((r) => h("div", { class: "found" },
          h("button", { type: "button", onclick: () => link(r.id) }, "Link"),
          h("span", {}, h("code", { class: "cite" }, citation(r.id)), " ", r.text)))
          : [h("p", { class: "muted" }, "Nothing found. Try other words.")]));
      } catch (error) { results.replaceChildren(fail(error)); }
    };

    const help = (r) => (r.guidance.length ? h("details", { class: "plain" },
      h("summary", {}, "In plain language"),
      r.guidance.map((g) => [
        h("p", {}, g.summary),
        h("p", {}, h("b", {}, "Why it matters: "), g.why),
        h("p", {}, h("b", {}, "How to do it: "), g.how),
        h("p", { class: "help" }, `Kotidam guidance (${g.title}), licensed ${g.licence}. It explains the requirement; it does not replace it.`)])) : null);
    const requirementRow = (r, label, action) => h("div", { class: "found" },
      h("button", { type: "button", onclick: action }, label),
      h("div", {}, h("code", { class: "cite" }, r.citation), " ", r.text, help(r)));

    const method = select(METHODS, "automated_test");
    const what = h("input", { type: "text", maxlength: 600 });
    const proof = h("input", { type: "text", maxlength: 600 });
    const forRequirement = select([["", "No particular requirement"],
      ...t.requirements.map((r) => [r.id, citation(r.id)])], "");

    return [
      h("p", {}, h("button", { type: "button", class: "quiet", onclick: () => { view.threat = null; render(); } }, "← Back to the design")),
      h("h1", {}, t.title),
      h("p", {},
        t.stale ? h("span", { class: "tag stale" }, "Needs another look") : null,
        h("span", { class: `tag decision-${t.disposition}` }, DECISIONS[t.disposition]),
        h("span", { class: "tag" }, t.category_label),
        SOURCES[t.source] ? h("span", { class: "tag" }, SOURCES[t.source]) : null),
      t.stale ? h("div", { class: "notice warn" }, h("b", {}, "Look at this again. "), t.stale_reason,
        " The earlier decision is shown below; confirm or change it.") : null,
      t.source === "ai" ? h("div", { class: "notice" }, "An AI model suggested this. Nobody has checked it. Treat it as an idea to consider, not a finding.") : null,
      t.description ? h("p", {}, t.description) : null,
      h("p", { class: "muted" }, `About: ${t.target_name}`),
      t.check ? h("div", { class: "next" }, h("b", {}, "Ask yourself: "), t.check) : null,

      h("h2", {}, "Your decision"),
      h("div", { class: "card" },
        field("What will you do about it?", decision),
        reasonField, risk,
        h("div", { class: "row gap-top" }, h("button", { type: "button", class: "primary", onclick: () => act(() =>
          api.put(`${base}/threats/${t.id}/review`, { disposition: decision.value, rationale: reason.value,
            owner: owner.value, likelihood: likelihood.value || null, impact: impact.value || null })) },
          t.stale ? "Confirm decision" : "Save decision")),
        t.reviewed_at ? h("p", { class: "help gap-top" }, `Last decided ${t.reviewed_at.slice(0, 10)}.`,
          t.risk ? ` Overall risk: ${t.risk}.` : "") : null),
      status,

      h("h2", {}, "Requirements that deal with this"),
      t.requirements.length ? t.requirements.map((r) => requirementRow(r, "Unlink",
        () => act(() => api.del(`${base}/threats/${t.id}/requirements/${encodeURIComponent(r.id)}`))))
        : h("p", { class: "muted" }, "None linked yet."),
      t.suggested_requirements.length ? h("div", { class: "card" },
        h("p", {}, h("b", {}, "Usually relevant"), " ", h("span", { class: "muted" }, "from this project's list")),
        t.suggested_requirements.map((r) => requirementRow(r, "Link", () => link(r.id)))) : null,
      h("div", { class: "card" },
        field("Find another requirement", query),
        h("div", { class: "row gap-top" }, h("button", { type: "button", onclick: find }, "Search")),
        results),

      h("h2", {}, "How you will check it"),
      t.tasks.length ? t.tasks.map((k) => h("div", { class: "found" },
        h("button", { type: "button", onclick: () => act(() => api.del(`${base}/threats/${t.id}/checks/${k.id}`)) }, "Remove"),
        h("span", {}, h("b", {}, Object.fromEntries(METHODS)[k.method]), `: ${k.description} `,
          h("span", { class: "muted" }, `Proof expected: ${k.expected_evidence}`),
          k.requirement_id ? h("code", { class: "cite" }, ` ${citation(k.requirement_id)}`) : null)))
        : h("p", { class: "muted" }, "No checks planned yet."),
      h("div", { class: "card" },
        field("How will it be checked?", method),
        field("What exactly will be checked?", what),
        field("What proof should exist afterwards?", proof, "For example a passing test, a review note or a report."),
        t.requirements.length ? field("Which requirement does this check?", forRequirement) : null,
        h("div", { class: "row gap-top" }, h("button", { type: "button", onclick: () => act(() =>
          api.post(`${base}/threats/${t.id}/checks`, { method: method.value, description: what.value,
            expected_evidence: proof.value, requirement: forRequirement.value || null })) }, "Add check"))),
      t.source === "user" ? h("p", {}, h("button", { type: "button", class: "danger", onclick: async () => {
        if (!window.confirm("Delete this threat?")) return;
        try { await api.del(`${base}/threats/${t.id}`); view.threat = null; await load(); render(); }
        catch (error) { status.replaceChildren(fail(error)); }
      } }, "Delete this threat")) : null,
    ];
  }

  // -- snapshots, export --

  function compareText(c) {
    const lines = [];
    const words = { elements: "part", flows: "data flow", boundaries: "trust boundary" };
    for (const [key, word] of Object.entries(words)) {
      for (const item of c[key].added) lines.push(`Added ${word}: ${item.name}`);
      for (const item of c[key].removed) lines.push(`Removed ${word}: ${item.name}`);
      for (const item of c[key].changed) lines.push(`Changed ${word} “${item.name}”: ${item.fields.join(", ").replaceAll("_", " ")}`);
    }
    return lines;
  }

  function snapshotPanel(status) {
    const note = h("input", { type: "text", maxlength: 300, placeholder: "Optional note, such as “before launch”" });
    return [
      h("h2", {}, "Snapshots"),
      h("p", { class: "muted" }, "A snapshot keeps the diagram exactly as it is now, so you can see later what changed."),
      design.snapshots.map((n) => h("div", { class: "found" },
        h("button", { type: "button", disabled: dirty, onclick: async () => {
          try { view.compare = { number: n.number, result: await api.get(`${base}/designs/${designId}/compare?before=${n.number}`) }; render(); }
          catch (error) { status.replaceChildren(fail(error)); }
        } }, "Compare with now"),
        h("span", {}, h("b", {}, `Snapshot ${n.number}`), ` · ${n.created_at.slice(0, 10)}`, n.note ? ` · ${n.note}` : ""))),
      view.compare ? h("div", { class: "notice" },
        h("b", {}, `Since snapshot ${view.compare.number}: `),
        compareText(view.compare.result).length
          ? h("ul", {}, compareText(view.compare.result).map((line) => h("li", {}, line)))
          : "nothing has changed.",
        view.compare.result.meaning_changed ? null
          : compareText(view.compare.result).length ? h("p", { class: "help" }, "Only names or notes changed; nothing that affects security.") : null) : null,
      h("div", { class: "row" }, h("div", { class: "grow" }, note),
        h("button", { type: "button", disabled: dirty, title: dirty ? "Save the diagram first" : "", onclick: async () => {
          try { await api.post(`${base}/designs/${designId}/snapshots`, { note: note.value }); await load(); render(); }
          catch (error) { status.replaceChildren(fail(error)); }
        } }, "Save a snapshot")),
    ];
  }

  async function exportAs(format) {
    const body = await api.text(`${base}/designs/${designId}/export?format=${format}`);
    download(`kotidam-design.${format === "json" ? "json" : "md"}`, body,
      format === "json" ? "application/json" : "text/markdown");
  }

  function render() {
    const open = view.threat && threats.find((t) => t.id === view.threat);
    if (open) { show(threatPage(open)); return; }
    view.threat = null;
    const status = h("p", { role: "status" });
    const g = groups();
    const filters = [
      ["review", `To review (${g.review.length})`],
      ["look", `Need another look (${g.look.length})`],
      ["decided", `Decided (${g.decided.length})`],
      ["all", `All (${g.all.length})`],
    ];
    if (view.filter === "review" && !g.review.length && g.look.length) view.filter = "look";
    draw();
    drawEditor();
    drawSaveBar();
    show(
      projectFrame(project, "design", design.name),
      h("h1", {}, design.name),
      h("div", { class: "next" }, h("b", {}, "Your next step: "), design.summary.next_step.text),
      view.message ? h("div", { class: "notice", role: "status" }, view.message) : null,
      h("div", { class: "workbench" }, h("div", { class: "canvas" }, svg, saveBar), editorBox),
      design.gaps.length ? h("details", { class: "card", open: design.gaps.length <= 4 },
        h("summary", {}, `${plural(design.gaps.length, "thing")} the diagram does not say yet`),
        h("p", { class: "help" }, "Kotidam assumes the cautious answer for anything unknown, so answering these can remove threats that do not apply."),
        h("ul", {}, design.gaps.map((gap) => h("li", {}, gap.text)))) : null,

      h("h2", {}, "What could go wrong"),
      h("p", { class: "muted" }, "Suggested from the diagram by fixed rules. A suggestion is a question to consider; it only counts as dealt with when you have decided."),
      h("div", { class: "row", role: "group", "aria-label": "Filter threats" },
        filters.map(([value, label]) => h("button", { type: "button",
          class: value === view.filter ? "primary" : "", "aria-pressed": String(value === view.filter),
          onclick: () => { view.filter = value; render(); } }, label))),
      g[view.filter].length ? g[view.filter].map(threatRow) : h("p", { class: "muted" }, "Nothing in this group."),
      ownThreatForm(status),
      ai.enabled ? h("div", { class: "card" },
        h("p", {}, h("b", {}, "Ask the local AI model for further ideas. "),
          h("span", { class: "muted" }, "It runs on this computer, cannot change anything, and its ideas arrive unreviewed and labelled.")),
        h("button", { type: "button", disabled: dirty, onclick: async (event) => {
          event.target.disabled = true;
          status.replaceChildren("Asking the model…");
          try {
            const result = await api.post(`${base}/designs/${designId}/ai-review`);
            await load();
            view.message = result.added.length ? `The AI model added ${plural(result.added.length, "idea")} to review.` : result.notice;
            view.filter = "review";
            render();
          } catch (error) { status.replaceChildren(fail(error)); event.target.disabled = false; }
        } }, "Ask for more ideas")) : null,
      status,
      snapshotPanel(status),
      h("h2", {}, "Export or delete"),
      h("div", { class: "row" },
        h("button", { type: "button", disabled: dirty, onclick: () => exportAs("markdown").catch((e) => status.replaceChildren(fail(e))) }, "Download summary as Markdown"),
        h("button", { type: "button", disabled: dirty, onclick: () => exportAs("json").catch((e) => status.replaceChildren(fail(e))) }, "Download design file (JSON)"),
        h("button", { type: "button", class: "danger", onclick: async () => {
          if (!window.confirm(`Delete “${design.name}” with its threats and decisions? This cannot be undone.`)) return;
          try { await api.del(`${base}/designs/${designId}`); dirty = false; location.hash = `#/p/${projectId}/design`; }
          catch (error) { status.replaceChildren(fail(error)); }
        } }, "Delete this design")),
    );
    view.message = null;
  }

  [meta, ai] = await Promise.all([api.get("/api/design-templates"), api.get("/api/meta").then((m) => m.ai)]);
  await load();
  const onKey = (event) => {
    if (!(event.ctrlKey || event.metaKey) || view.threat) return;
    if (event.target.closest && event.target.closest("input, textarea, select")) return; // the field's own undo
    const key = event.key.toLowerCase();
    if (key === "z" && !event.shiftKey) { event.preventDefault(); undo(); }
    else if ((key === "z" && event.shiftKey) || key === "y") { event.preventDefault(); redo(); }
  };
  const onClose = (event) => { if (dirty) event.preventDefault(); };
  document.addEventListener("keydown", onKey);
  window.addEventListener("beforeunload", onClose);
  closeDesign();
  active = {
    hash: `#/p/${projectId}/d/${designId}`,
    isDirty: () => dirty,
    dispose: () => {
      document.removeEventListener("keydown", onKey);
      window.removeEventListener("beforeunload", onClose);
    },
  };
  render();
}
