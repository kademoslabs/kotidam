// Light or dark, chosen by the person and remembered in this browser.
// Loaded before the page is drawn so that the right colours are there from the first moment.
// Until a choice is made, the computer's own setting is followed.
(function () {
  "use strict";
  var KEY = "kotidam.theme";
  var root = document.documentElement;
  var dark = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;

  function stored() {
    try {
      var value = window.localStorage.getItem(KEY);
      return value === "light" || value === "dark" ? value : null;
    } catch (error) {
      return null; // storage switched off: follow the computer's setting
    }
  }

  function apply(theme) {
    root.setAttribute("data-theme", theme);
    // "only light" tells the browser not to darken the page by itself.
    var scheme = document.querySelector('meta[name="color-scheme"]');
    if (scheme) scheme.setAttribute("content", theme === "dark" ? "dark" : "only light");
    var buttons = document.querySelectorAll("[data-theme-choice]");
    for (var i = 0; i < buttons.length; i += 1) {
      var chosen = buttons[i].getAttribute("data-theme-choice") === theme;
      buttons[i].setAttribute("aria-pressed", chosen ? "true" : "false");
    }
  }

  function current() {
    return stored() || (dark && dark.matches ? "dark" : "light");
  }

  function choose(theme) {
    try { window.localStorage.setItem(KEY, theme); } catch (error) { /* not remembered */ }
    apply(theme);
  }

  apply(current());
  if (dark && dark.addEventListener) {
    dark.addEventListener("change", function () { if (!stored()) apply(current()); });
  }
  document.addEventListener("DOMContentLoaded", function () {
    apply(current());
    var buttons = document.querySelectorAll("[data-theme-choice]");
    for (var i = 0; i < buttons.length; i += 1) {
      buttons[i].addEventListener("click", function (event) {
        choose(event.currentTarget.getAttribute("data-theme-choice"));
      });
    }
  });
})();
