# ADR-027 — The interface carries the project's own mark and colours (extends ADR-021)

Status: accepted

Date / owner / reviewer: 27 December 2026 / maintainer / pending

## Context and constraints

ADR-021 gave the interface one stylesheet built on named colour tokens, with a placeholder mark and a generic blue. The project now has brand assets in `assets/branding/`: a shield with a letter K, a wordmark, an icon, and a palette of teal, blue and navy with separate values for light and dark backgrounds. The interface must still load nothing from outside and use no inline styles.

## Linked research and evidence

Code: `src/kotidam/web/ui/index.html`, `app.css`, `favicon.svg`. Tests: `tests/test_web.py` (contrast, tokens), `tests/test_release.py` (icon copy), `tests/test_browser.py`.

## Decision

- **Tab icon.** `favicon.svg` is copied into the interface's files and served by Kotidam. A test fails if the copy differs from the original.
- **Top bar.** The shield and the wordmark are written into the page as shapes, not loaded as images, so their colours come from the theme: the dark-background palette in the dark theme, the light-background palette in the light theme. The link still reads "Kotidam" to assistive technology.
- **Colours.** The theme tokens take the brand values: blue `#2167B8` as the accent on light, teal `#56E4C1` as the accent on dark, navy `#081521` as the dark background and as text on light. Two new tokens, `--brand-a` and `--brand-b`, hold the teal and blue for the mark.
- The contrast test from ADR-021 applies unchanged. Every text pairing still meets 4.5 to 1, and field edges 3 to 1, in both themes; values that did not were adjusted, not excepted.
- State colours (good, warning, bad) are not brand colours and keep their meaning.
- The README uses the banner, and shows a light or dark screenshot to match the reader's setting.

## Consequences

- The app and the repository now look like one product.
- The shapes of the mark exist in two places: `assets/branding/` and `index.html`. A change to the logo must be made in both; the icon is covered by a test, the shapes in the page are not.
- No designer has reviewed how the assets were applied.

## Revisit when

The brand assets change, or a designer reviews the interface.
