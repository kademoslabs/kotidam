// Build page elements without ever treating text as HTML.
export function h(tag, attrs, ...children) {
  const element = document.createElement(tag);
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

export function show(...nodes) {
  const main = document.getElementById("main");
  main.replaceChildren(...nodes.flat(Infinity).filter(Boolean));
  main.focus({ preventScroll: true });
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
  const [, version, local] = id.split(":");
  return `v${version}-${local}`;
}
