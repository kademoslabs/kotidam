# Scanner rules shipped with Kotidam

`semgrep/` holds a small set of first-party Semgrep rules, licensed Apache-2.0 like the rest of
the code. Kotidam does not ship or download rules from any registry.

The pack is deliberately small. `pack.json` states exactly what it covers, and Kotidam repeats
that statement beside every Semgrep scan so that "nothing found" is never read as more than it is.

To use your own or a larger rule set, run Semgrep yourself and import the SARIF file.
