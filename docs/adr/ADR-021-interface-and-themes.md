# ADR-021 — One stylesheet built on named tokens, with a light and a dark theme the person chooses

Status: accepted

Date / owner / reviewer: 27 December 2026 / maintainer / pending

## Context and constraints

The first pages were functional but plain, put every feature of a project on one long page, and followed the computer's light or dark setting with no way to choose. Browser extensions that recolour pages (Dark Reader is the common one) and browsers that darken pages by themselves could change the colours again, sometimes making text hard to read. The interface must stay free of a build step and of third-party code (ADR-011), and the strict content security policy forbids inline scripts and styles.

## Linked research and evidence

Research items R5.1 and R5.5. Code: `src/kotidam/web/ui/` (`app.css`, `theme.js`, `shell.js`, `app.js`, `learn.js`, `help.js`). Tests: `tests/test_browser.py`, `tests/test_web.py`.

## Options considered

1. **Adopt a component library or CSS framework.** A consistent look quickly, but a new dependency or a build step, and third-party code in a security tool's page.
2. **Keep following the computer's setting only.** Nothing to build, but no choice for the person and no defence against recolouring.
3. **Our own small design system in one stylesheet, with an explicit theme switch.** Chosen.

## Decision

**Structure.**

- A top bar with three destinations: Projects, Learn and Help. A project has four areas, each its own page: Overview, Requirements, Design and threats, Checks on your code. Every page inside a project shows where you are and the same four links.
- A project's overview shows one next step and the four stages. Numbers, export and delete are folded away under "Numbers, export and delete": present, but not in the way.
- Each page sets the browser tab's title. On a change of page, keyboard focus moves to the new content; on first load it stays at the top so that "Skip to content" is the first stop.

**Look.**

- Every colour, space, radius and font comes from a named token defined once for light and once for dark. Components never state a colour of their own, so a new component needs no dark-mode rule.
- System fonts only. No font, icon set, image or script is fetched from anywhere.
- Text and its background meet a contrast of at least 4.5 to 1 in both themes, and the edges of fields and buttons at least 3 to 1. A test computes this from the stylesheet.
- State is never shown by colour alone: every tag carries a word.
- Motion is limited to short colour transitions and is off when the person has asked their system for reduced motion. A print style hides the navigation.

**Theme.**

- "Light" and "Dark" buttons in the top bar. Until one is pressed, the computer's setting is followed. A choice is remembered in the browser's local storage as the single word `light` or `dark`; nothing else is stored there.
- A small script loaded before the page is drawn sets the theme, so there is no flash of the wrong colours. It is a file served by Kotidam, as the content security policy requires.
- To keep other software from recolouring the page:
  - the page carries `<meta name="darkreader-lock">`, which Dark Reader documents as the way for a site with its own dark theme to ask to be left alone;
  - the page declares its colour scheme to the browser, as `only light` in the light theme (which asks the browser not to darken it automatically) and `dark` in the dark theme.
- The operating system's high-contrast ("forced colours") mode is deliberately **not** overridden. It is an accessibility setting, and the person's need comes first.

## Consequences

- The page looks the same with or without a recolouring extension that honours the lock.
- **Checked once with Dark Reader installed** (version 4.9.138, in Chromium, 27 December 2026, for 0.8): the extension darkened a plain test page and left Kotidam's pages unchanged in both themes. This was a check by hand, not an automated test, and covers one extension in one browser. The lock is a request that an extension chooses to honour.
- No visual designer and no user has reviewed the new look. Keyboard use and focus are tested in Chromium, Firefox and WebKit, with automated accessibility rules from 0.8; no screen reader was used.
- The stylesheet is hand-written and must be kept consistent by review.

## Revisit when

Someone reports recolouring that the lock does not stop; a screen-reader review finds problems; or the interface grows beyond what one hand-written stylesheet can keep consistent.
