// Build page elements without ever treating text as HTML.
export function h(tag, attrs, ...children) {
  const element = document.createElement(tag);
  // Code blocks scroll sideways when a line is long; a keyboard user must be able to reach them.
  if (tag === "pre") element.tabIndex = 0;
  for (const [name, value] of Object.entries(attrs || {})) {
    if (value === false || value === null || value === undefined) continue;
    if (name === "class") element.className = value;
    else if (name.startsWith("on")) element.addEventListener(name.slice(2), value);
    else if (value === true) element.setAttribute(name, "");
    else element.setAttribute(name, String(value));
  }
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    element.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return element;
}

let shownBefore = false;

export function show(...nodes) {
  const main = document.getElementById("main");
  main.replaceChildren(...nodes.flat(Infinity).filter(Boolean));
  // On a change of page, move keyboard focus to the new content. On the very first page,
  // leave it at the top so that Tab starts with "Skip to content" and the menu.
  if (shownBefore) main.focus({ preventScroll: true });
  shownBefore = true;
  window.scrollTo(0, 0);
}

export function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = h("a", { href: url, download: name });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const LABELS = {
  applicable: "Applies",
  not_applicable: "Does not apply",
  unknown: "To be decided",
  not_assessed: "Not assessed",
  pass: "Met",
  fail: "Not met",
  stale: "Evidence out of date",
  automated_test: "An automated test",
  manual_review: "A person reviewed it",
  design_evidence: "A design document",
};

export function tag(value) {
  return h("span", { class: `tag ${value}` }, LABELS[value] || value);
}

export function citation(id) {
  // ASVS asks to be cited without the leading "V" (v5.0.0-1.2.5); AISVS keeps its "C".
  const [standard, version, local] = id.split(":");
  return `v${version}-${standard === "asvs" ? local.replace(/^V/, "") : local}`;
}

// The same for drawings. Only attributes and text are set; nothing is parsed as markup.
export function s(tag, attrs, ...children) {
  const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(attrs || {})) {
    if (value === false || value === null || value === undefined) continue;
    if (name.startsWith("on")) element.addEventListener(name.slice(2), value);
    else element.setAttribute(name, String(value));
  }
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    element.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return element;
}

export function fail(error) {
  return h("p", { class: "error", role: "alert" }, error.message || String(error));
}

export function field(label, control, help) {
  return h("label", {}, label, help ? h("span", { class: "help" }, help) : null, control);
}

export function select(options, current, attrs) {
  return h("select", attrs || {}, options.map(([value, text]) =>
    h("option", { value, selected: value === current }, text)));
}
