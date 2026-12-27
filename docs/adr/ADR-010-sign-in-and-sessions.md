# ADR-010 — One-time sign-in link and header-carried sessions, no cookies

Status: accepted

Date / owner / reviewer: 26 December 2026 / maintainer / pending

## Context and constraints

Kotidam listens on `127.0.0.1`. Any program run by any user of the computer can connect to that port, and any web page in the user's browser can send requests to it. The UI therefore needs a session, but a local tool must not ask the user to invent a password. Cookies are a poor fit on loopback: browsers share cookies between every port on `127.0.0.1`, so another local web application could receive or overwrite Kotidam's cookie.

## Linked research and evidence

Research item R1.4. Tests: `tests/test_web.py` (sign-in, session, Host and Origin tests), `tests/test_cli.py` (real server journey).

## Options considered

1. **Session cookie** set after a one-time link. Familiar, protected from script by `HttpOnly`, but shared across loopback ports and sent automatically, which is what makes request forgery possible.
2. **Long-lived token in the URL** (the approach of some notebook servers). Simple, but the token ends up in browser history, logs and process listings.
3. **One-time code in the URL fragment, exchanged for a session token kept in the browser tab and sent in the `Authorization` header.** Chosen.

## Decision

- `kotidam start` and `kotidam open` create a random one-time code. Only its SHA-256 is stored, in an owner-only file in the data folder. It works once, for five minutes, and is destroyed after five wrong guesses.
- The code is placed after `#` in the link. Browsers never send that part to a server, so it cannot reach access logs. The page removes it from the address bar immediately.
- The browser is opened through an owner-only forwarding page, so the code is not visible in the list of running programs. The link is also printed in the user's own terminal as a fallback.
- The server exchanges the code for a random session token. The server keeps only the token's hash, in memory. The browser keeps the token in `sessionStorage`, which is private to one tab and one origin (including the port), and sends it in a header.
- Sessions end after 30 minutes without use, after 12 hours regardless, on sign-out, and whenever the server stops. These are the values NIST SP 800-63B sets for its middle assurance level.
- At most 8 sessions exist at once; a ninth sign-in ends the one used least recently. A tab that signs in again gives up the session it held. Help lists the open sessions and can end the others (added in 0.8, [ADR-029](ADR-029-security-log-and-recorded-exceptions.md)).
- Five wrong codes cancel the pending link. Only a program already running as the user can send them, and the remedy is `kotidam open`; sessions already open are unaffected. There is no second factor: see "One factor" in the [security reference](../security-reference.md).
- Every API route except the health check and the code exchange requires a session. The `Host` allowlist and `Origin` check from ADR-005 stay in place.

## Consequences and risks

- A request forged by another website cannot carry the token, because the browser does not attach headers automatically. The Origin check remains as a second layer.
- Script running in the page could read the token. This is why the UI never builds HTML from text and the content security policy forbids inline and remote script.
- Each new tab needs a new link (`kotidam open`). This is a deliberate trade of convenience for isolation and should be watched in usability testing.
- Restarting the server signs everyone out.
- On a computer shared with other people, the link shown in the terminal is as private as the terminal.

## Revisit when

A team or server profile is designed (accounts and roles will be needed); usability testing shows the per-tab link is a real obstacle; or a browser changes how `sessionStorage` or fragments behave.
