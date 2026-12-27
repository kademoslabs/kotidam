// Pieces every page shares: the browser tab's title, the main menu, and a project's own menu.
import { h } from "/ui/dom.js";

export function setTitle(text) {
  document.title = text ? `${text} · Kotidam` : "Kotidam";
}

// Mark which entry of the main menu the current page belongs to.
export function setNav(name) {
  for (const link of document.querySelectorAll("#nav a")) {
    if (link.dataset.nav === name) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
}

export function crumbs(items) {
  return h("nav", { "aria-label": "You are here" },
    h("ol", { class: "crumbs" }, items.map(([text, href]) =>
      h("li", {}, href ? h("a", { href }, text) : h("span", { "aria-current": "page" }, text)))));
}

export const PROJECT_TABS = [
  ["overview", "Overview", ""],
  ["requirements", "Requirements", "/requirements"],
  ["design", "Design and threats", "/design"],
  ["checks", "Checks on your code", "/checks"],
  ["review", "Review", "/review"],
];

// The top of every page inside a project: where you are, and the project's five areas.
export function projectFrame(project, active, extra) {
  setNav("projects");
  const here = PROJECT_TABS.find(([id]) => id === active);
  const trail = [["Projects", "#/"], [project.name, active === "overview" && !extra ? null : `#/p/${project.id}`]];
  if (extra) trail.push([here[1], `#/p/${project.id}${here[2]}`], [extra, null]);
  return [
    crumbs(trail),
    h("nav", { class: "tabs", "aria-label": "Project" }, PROJECT_TABS.map(([id, text, path]) =>
      h("a", { href: `#/p/${project.id}${path}`, "aria-current": id === active ? "page" : null }, text))),
  ];
}
