"""The real page in a real browser: the screens a person uses, driven end to end.

Optional. Needs the ``browser`` dependency group and a Chromium build:

    uv run --group browser playwright install chromium
    uv run --group browser pytest -m browser

``KOTIDAM_BROWSER`` chooses the engine: ``chromium`` (the default), ``firefox`` or ``webkit``.
``KOTIDAM_BROWSER_PATH`` may name a browser executable to use instead.
``KOTIDAM_REQUIRE_BROWSER=1`` turns "cannot run" into a failure, for CI.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
import socket
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

pytestmark = pytest.mark.browser
REQUIRED = os.environ.get("KOTIDAM_REQUIRE_BROWSER") == "1"
# Which browser engine to drive: chromium (the default), firefox or webkit.
ENGINE = os.environ.get("KOTIDAM_BROWSER", "chromium")
if ENGINE not in ("chromium", "firefox", "webkit"):
    raise RuntimeError("KOTIDAM_BROWSER must be chromium, firefox or webkit")
RECORDED = Path(__file__).resolve().parent / "data" / "scans"


def _unavailable(reason: str) -> None:
    if REQUIRED:
        pytest.fail(reason)
    pytest.skip(reason)


class Session:
    """A running server, one browser page, and a record of what the page did."""

    def __init__(self, page: Any, port: int, new_link: Callable[[], str]) -> None:
        self.page = page
        self.origin = f"http://127.0.0.1:{port}"
        self.new_link = new_link
        self.errors: list[str] = []
        self.elsewhere: list[str] = []
        self.refused: list[int] = []
        page.on("pageerror", lambda error: self.errors.append(str(error)))
        page.on(
            "request",
            lambda r: (
                None
                if r.url.startswith((self.origin + "/", "blob:"))
                else self.elsewhere.append(r.url)
            ),
        )
        page.on("response", lambda r: self.refused.append(r.status) if r.status >= 400 else None)

    def sign_in(self) -> None:
        self.page.goto(self.new_link())
        self.page.wait_for_selector("text=Start a new project")


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    try:
        # Loaded by name so that type checking works without the optional group installed.
        api: Any = importlib.import_module("playwright.sync_api")
    except ImportError:
        _unavailable("the optional 'browser' dependency group is not installed")
    sync_playwright, Error = api.sync_playwright, api.Error
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = int(probe.getsockname()[1])
    base = [sys.executable, "-m", "kotidam", "--home", str(tmp_path / "data")]
    server = subprocess.Popen(  # noqa: S603
        [*base, "start", "--port", str(port), "--no-browser"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8",
    )  # fmt: skip
    assert server.stdout is not None
    for line in server.stdout:
        if "Ctrl+C" in line:
            break

    def new_link() -> str:
        out = subprocess.run(  # noqa: S603
            [*base, "open", "--no-browser"],
            capture_output=True, text=True, encoding="utf-8", check=True,
        ).stdout  # fmt: skip
        found = re.search(rf"http://127\.0\.0\.1:{port}/#code=[\w-]+", out)
        assert found, out
        return found.group(0)

    try:
        with sync_playwright() as playwright:
            try:
                browser = getattr(playwright, ENGINE).launch(
                    executable_path=os.environ.get("KOTIDAM_BROWSER_PATH") or None
                )
            except Error as exc:
                _unavailable(f"no {ENGINE} to run: {str(exc).splitlines()[0]}")
            page = browser.new_page(viewport={"width": 1320, "height": 900})
            page.set_default_timeout(8000)
            yield Session(page, port, new_link)
            browser.close()
    finally:
        subprocess.run([*base, "stop"], capture_output=True, check=False)  # noqa: S603
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()


def test_requirements_screens_from_sign_in_to_sign_out(session: Session) -> None:
    page = session.page
    session.sign_in()
    assert "#code=" not in page.url, "the one-time code must be erased from the address bar"
    assert page.evaluate("document.cookie") == ""

    # The questionnaire, start to finish.
    page.get_by_role("link", name="Start a new project").click()
    page.locator("#name").fill("Browser test shop")
    page.get_by_role("button", name="Continue").click()
    while page.get_by_role("button", name="Continue").count():
        first_question = page.locator("fieldset").first
        first_question.get_by_role("radio").first.check()
        page.get_by_role("button", name="Continue").click()
        page.wait_for_timeout(50)
    page.wait_for_selector("text=How thorough should the list be?")
    page.get_by_role("button", name="Create my requirements list").click()
    page.wait_for_selector("text=Where this project stands")
    assert page.inner_text("h1") == "Browser test shop"
    assert page.title() == "Browser test shop · Kotidam"
    assert re.search(r"/#/p/[0-9a-f-]{36}$", page.url)
    assert page.locator("ol.path > li").count() == 4
    assert page.locator("ol.path > li.current").count() == 1

    # The overview's next step leads to the list of requirements.
    page.locator(".hero").get_by_role("link").click()
    page.wait_for_selector("h1:has-text('Requirements')")

    # Search.
    page.locator("#ask").fill("how should passwords be stored?")
    page.get_by_role("button", name="Search").click()
    page.wait_for_selector("text=Matching requirements")
    assert page.locator("[aria-live] .req").count() > 0

    # One requirement: overrule it (a reason is demanded), then record evidence.
    page.get_by_role("button", name=re.compile(r"^Apply \(")).click()
    page.locator("button.req").filter(has_text="v5.0.0-1.2.4").first.click()
    page.wait_for_selector("text=Does it apply to this project?")
    assert page.locator("text=In plain language").count() == 1
    page.locator("#applies").select_option("not_applicable")
    page.get_by_role("button", name="Save decision").click()
    page.wait_for_selector("[role=alert]")
    page.locator("#applies").select_option("applicable")
    page.locator("#verdict").select_option("pass")
    page.locator("#evidence").fill("tests/test_queries.py")
    page.get_by_role("button", name="Save status").click()
    page.wait_for_selector(".tag.pass")
    page.get_by_role("button", name=re.compile("Back to the list")).click()
    page.get_by_role("button", name=re.compile(r"^Met \(1\)")).click()
    assert page.locator("#list > button.req").count() == 1, "search results aside, one is met"

    # Sign out: the session is gone and the old tab cannot read anything.
    page.get_by_role("button", name="Sign out").click()
    page.wait_for_selector("text=Open Kotidam from your terminal")
    assert page.evaluate("sessionStorage.length") == 0
    page.goto(session.origin + "/#/")
    page.wait_for_selector("text=Open Kotidam from your terminal")

    assert session.errors == []
    assert session.elsewhere == []
    assert session.refused == [422], "only the refused exclusion without a reason"


def test_design_editor_and_threat_review(session: Session) -> None:
    page = session.page
    session.sign_in()
    page.get_by_role("button", name="Look at a sample project").click()
    page.wait_for_selector("text=Where this project stands")
    page.get_by_role("link", name="Design and threats", exact=True).click()
    page.wait_for_selector("h1:has-text('Design and threats')")
    page.get_by_role("button", name=re.compile("Application with an AI assistant")).click()
    page.wait_for_selector("svg.diagram g.part")
    assert page.locator("svg.diagram g.part").count() == 5
    assert page.locator("svg.diagram g.flow").count() == 7
    status = page.locator(".savebar [role=status]")

    def position(part: str) -> str:
        found = page.locator(f'svg.diagram g.part[data-id="{part}"]').get_attribute("transform")
        assert found
        return str(found)

    # Keyboard: select an arrow, change a fact; undo brings it back and the page is clean again.
    page.locator('svg.diagram g.flow[data-id="f-prompt"]').focus()
    page.keyboard.press("Enter")
    assert page.inner_text(".editor h3") == "Data flow"
    encrypted = page.locator(".editor select").nth(2)
    encrypted.select_option("no")
    assert "Unsaved changes" in status.inner_text()
    assert "risky" in (page.locator('g.flow[data-id="f-prompt"]').get_attribute("class") or "")
    page.get_by_role("button", name="Undo").click()
    assert "All changes saved" in status.inner_text()
    assert page.locator(".editor select").nth(2).input_value() == "yes"
    page.get_by_role("button", name="Redo").click()
    assert page.locator(".editor select").nth(2).input_value() == "no"
    page.get_by_role("button", name="Undo").click()

    # Mouse drag and arrow keys move parts; Ctrl+Z undoes; several nudges are one step.
    start = position("user")
    box = page.locator('g.part[data-id="user"]').bounding_box()
    assert box
    page.mouse.move(box["x"] + 20, box["y"] + 20)
    page.mouse.down()
    page.mouse.move(box["x"] + 20, box["y"] + 120, steps=5)
    page.mouse.up()
    assert position("user") != start
    app_start = position("app")
    page.locator('g.part[data-id="app"]').focus()
    for _ in range(3):
        page.keyboard.press("ArrowDown")
    assert page.evaluate("document.activeElement.getAttribute('data-id')") == "app"
    page.keyboard.press("Control+z")
    assert position("app") == app_start
    page.keyboard.press("Control+z")
    assert position("user") == start
    assert "All changes saved" in status.inner_text()

    # Tidy up arranges every part without overlap and can be undone.
    page.get_by_role("button", name="Tidy up").click()
    places = [position(p) for p in ("user", "app", "documents", "model", "ticketing")]
    assert len(set(places)) == 5
    page.get_by_role("button", name="Undo").click()

    # A name is text, never markup.
    page.get_by_role("button", name="+ Data store").click()
    page.locator(".editor input[type=text]").first.fill("Audit <b>log</b>")
    assert page.locator("g.part.selected text.name").text_content() == "Audit <b>log</b>"
    assert page.locator("svg.diagram b").count() == 0

    # Leaving with unsaved work asks first; declining keeps the work.
    trail = page.get_by_role("navigation", name="You are here")
    design_url = page.url
    page.once("dialog", lambda dialog: dialog.dismiss())
    trail.get_by_role("link", name="Design and threats").click()
    page.wait_for_timeout(200)
    assert page.url == design_url
    assert page.locator("g.part.selected text.name").text_content() == "Audit <b>log</b>"
    page.get_by_role("button", name="Save diagram").click()
    page.wait_for_selector(".notice[role=status]")
    assert "new threat" in page.inner_text(".notice[role=status]")

    # Decide a threat: a reason, an owner and a risk are demanded.
    page.get_by_role("button", name=re.compile("carry instructions")).first.click()
    page.wait_for_selector("text=Your decision")
    card = page.locator(".card").first
    card.locator("select").first.select_option("mitigate")
    page.get_by_role("button", name="Save decision").click()
    page.wait_for_selector("[role=alert]")
    card.locator("textarea").fill("Inputs are screened before they reach the model.")
    card.locator("input[type=text]").fill("Platform team")
    card.locator(".risk-fields select").nth(0).select_option("medium")
    card.locator(".risk-fields select").nth(1).select_option("high")
    page.get_by_role("button", name="Save decision").click()
    page.wait_for_selector("text=Overall risk: high")

    # Plain-language help sits beside the requirement; link it and plan a check.
    row = page.locator(".found", has_text="v1.01-C2.1.3")
    row.locator("summary").click()
    assert row.locator("text=Why it matters").is_visible()
    row.get_by_role("button", name="Link").click()
    page.wait_for_selector("button:has-text('Unlink')")
    checks = page.locator(".card", has_text="How will it be checked?")
    checks.locator("input[type=text]").nth(0).fill("Injection test suite")
    checks.locator("input[type=text]").nth(1).fill("CI report")
    page.get_by_role("button", name="Add check").click()
    page.wait_for_selector("text=Proof expected: CI report")

    # Changing the design re-opens the decision.
    page.get_by_role("button", name=re.compile("Back to the design")).click()
    page.locator('g.flow[data-id="f-prompt"]').click(force=True)
    page.locator(".editor select").nth(3).select_option("no")
    page.get_by_role("button", name="Save diagram").click()
    page.wait_for_selector(".notice[role=status]")
    assert "1 earlier decision needs another look" in page.inner_text(".notice[role=status]")
    assert "(1)" in page.get_by_role("button", name=re.compile("Need another look")).inner_text()

    # Snapshot, compare, download; leaving a saved page asks nothing.
    page.get_by_role("button", name="Save a snapshot").click()
    page.wait_for_selector("text=Snapshot 1")
    page.get_by_role("button", name="Compare with now").click()
    page.wait_for_selector("text=nothing has changed")
    with page.expect_download() as download:
        page.get_by_role("button", name="Download summary as Markdown").click()
    assert download.value.suggested_filename == "kotidam-design.md"
    trail.get_by_role("link", name="Design and threats").click()
    page.wait_for_selector("text=1 need another look")

    assert session.errors == []
    assert session.elsewhere == []
    assert session.refused == [422], "only the refused decision without a reason"


def test_checks_page_import_review_and_run(session: Session, tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    recorded = repo / "tests" / "data" / "scans"
    hostile = repo / "fixtures" / "adversarial" / "sarif"
    code = tmp_path / "code"
    (code / "notes_api").mkdir(parents=True)
    demo = (repo / "fixtures" / "demo-project" / "notes_api" / "app.py").read_bytes()
    (code / "notes_api" / "app.py").write_bytes(demo)
    page = session.page
    dialogs: list[str] = []

    def on_dialog(dialog: Any) -> None:
        dialogs.append(dialog.message)
        dialog.accept()

    page.on("dialog", on_dialog)
    session.sign_in()
    page.get_by_role("button", name="Look at a sample project").click()
    page.wait_for_selector("text=Where this project stands")
    page.get_by_role("link", name="Checks on your code", exact=True).click()
    page.wait_for_selector("h1:has-text('Checks on your code')")
    assert "Run a check on your code, or import results" in page.inner_text(".next")
    assert page.get_by_role("button", name="Run", exact=True).first.is_disabled(), "no folder yet"

    # Import real scanner output: findings appear with their place and a suggested requirement.
    picker = page.locator("input[type=file]")
    picker.set_input_files(str(recorded / "semgrep.sarif"))
    page.wait_for_selector("h2:has-text('Findings (4)')")
    assert "imported file" in page.inner_text("main")
    page.locator("summary:has-text('Limits of this scan')").click()
    assert "did not run this scan" in page.inner_text("main")
    finding = page.locator("details.card").filter(has_text="SQL text is built")
    finding.locator("summary").click()
    assert "notes_api/app.py, line 33" in finding.inner_text()
    assert finding.locator(".tag.review-open").inner_text() == "Not decided"
    finding.get_by_role("button", name="Look into this finding").click()
    page.wait_for_selector("text=How to fix this kind of problem")
    assert "Build database queries with parameters" in finding.inner_text()
    assert "Save the project's source folder above" in finding.inner_text(), "no folder chosen yet"
    finding.get_by_role("button", name="Link to v5.0.0-1.2.4").click()
    page.wait_for_selector("button[aria-label='Remove link to v5.0.0-1.2.4']")
    assert finding.get_by_role("button", name=re.compile("local model")).count() == 0, "AI is off"

    # A decision: calling it a false alarm is refused without saying what was checked.
    choice = finding.locator("select").first
    choice.select_option("false_positive")
    finding.locator("textarea").nth(0).fill("The value is a fixed table name from our own code.")
    finding.get_by_role("button", name="Save decision").click()
    page.wait_for_selector("[role=alert]:has-text('what you checked')")
    assert finding.locator(".tag.review-open").count() == 1, "nothing was recorded"
    finding.locator("textarea").nth(0).fill("The value is a fixed table name from our own code.")
    finding.locator("textarea").nth(1).fill(
        "Read notes_api/app.py lines 28 to 35 with a colleague."
    )
    finding.get_by_role("button", name="Save decision").click()
    page.wait_for_selector("summary:has-text('Decided (1)')")
    assert "3 to decide or still to fix" in page.inner_text("main")
    decided = page.locator("details.card").filter(has_text="SQL text is built")
    # It has moved into the folded "Decided" group, so read its text rather than what is visible.
    assert decided.locator(".tag.review-false_positive").text_content() == "False alarm"
    assert "Decide what to do about 3 findings" in page.inner_text(".next")

    # The same file again adds nothing; a damaged file is refused and says why.
    picker.set_input_files(str(recorded / "semgrep.sarif"))
    page.wait_for_selector("[role=alert]:has-text('already imported')")
    picker.set_input_files(str(hostile / "truncated.sarif"))
    page.wait_for_selector("[role=alert]:has-text('was not imported')")
    assert page.locator("h2:has-text('Findings (4)')").count() == 1

    # Hostile text in a results file is shown as text and runs nothing.
    picker.set_input_files(str(hostile / "hostile-messages.sarif"))
    page.wait_for_selector("h2:has-text('Findings (6)')")
    assert "<img src=x onerror=" in page.inner_text("main")
    assert page.locator("main img, main script, main a[href^='javascript']").count() == 0

    # The inventory is its own list.
    picker.set_input_files(str(recorded / "trivy-inventory.cdx.json"))
    page.wait_for_selector("td:has-text('jinja2')")

    # A folder Kotidam should not scan is refused; a sensible one is saved.
    folder = page.locator("input[placeholder^='/home/you']")
    folder.fill(tmp_path.anchor)  # the top of the disk
    page.get_by_role("button", name="Save folder").click()
    page.wait_for_selector("[role=alert]:has-text('too broad')")
    folder.fill(str(code))
    page.get_by_role("button", name="Save folder").click()
    page.wait_for_selector("button:has-text('Forget folder')")

    # With the folder known, the code around a finding is shown, read just now and never stored.
    # Chosen by its own heading: other open findings list this one's title in their forms.
    shell = page.locator("details.card:has(> summary:has-text('A shell command is built'))")
    shell.locator("> summary").click()
    shell.get_by_role("button", name="Look into this finding").click()
    page.wait_for_selector("pre.code .hit")
    assert "shell=True" in shell.locator("pre.code .hit").first.inner_text()
    assert "FIXTURE:command-injection" in shell.locator("pre.code").first.inner_text()

    # Where a scanner and the sandbox exist, run one and watch it finish on its own.
    secrets = page.locator(".found").filter(has_text="Secrets left in files")
    run = secrets.get_by_role("button", name="Run", exact=True)
    if run.is_enabled():
        run.click()
        page.wait_for_selector("text=1 file scanned", timeout=30000)
        assert "A scan is running" not in page.inner_text(".next")

    assert dialogs == [] and session.errors == [] and session.elsewhere == []
    assert session.refused == [422, 422, 422], (
        "the decision without evidence, the damaged file and the refused folder"
    )


def test_themes_keyboard_lessons_and_help(session: Session) -> None:
    page = session.page
    theme = "document.documentElement.dataset.theme"
    background = "getComputedStyle(document.body).backgroundColor"

    # With no choice made, the computer's own setting is followed.
    page.emulate_media(color_scheme="dark")
    session.sign_in()
    assert page.evaluate(theme) == "dark"
    assert page.evaluate("localStorage.getItem('kotidam.theme')") is None
    dark = page.evaluate(background)
    # Tools that recolour pages are asked to leave this one alone.
    assert page.locator("meta[name=darkreader-lock]").count() == 1

    # A choice wins over the computer's setting, is remembered, and survives a reload.
    page.get_by_role("button", name="Light", exact=True).click()
    assert page.evaluate(theme) == "light" and page.evaluate(background) != dark
    assert page.get_by_role("button", name="Light", exact=True).get_attribute("aria-pressed") == (
        "true"
    )
    assert page.locator("meta[name=color-scheme]").get_attribute("content") == "only light"
    page.reload()
    page.wait_for_selector("text=Start a new project")
    assert page.evaluate(theme) == "light"
    assert page.evaluate("localStorage.length") == 1, "only the theme is kept in the browser"
    page.get_by_role("button", name="Dark", exact=True).click()
    assert page.evaluate(background) == dark
    assert page.locator("meta[name=color-scheme]").get_attribute("content") == "dark"

    # Keyboard only: the first stop skips to the content; every stop shows where it is.
    page.reload()
    page.wait_for_selector("text=Start a new project")
    page.keyboard.press("Tab")
    assert page.evaluate("document.activeElement.textContent") == "Skip to content"
    seen = []
    for _ in range(12):
        page.keyboard.press("Tab")
        seen.append(page.evaluate("document.activeElement.textContent.trim()"))
        outline = page.evaluate("getComputedStyle(document.activeElement).outlineStyle")
        assert outline != "none", f"no visible focus on {seen[-1]!r}"
        if seen[-1] == "Learn":
            break
    assert seen[:3] == ["Kotidam", "Projects", "Learn"], seen
    page.keyboard.press("Enter")
    page.wait_for_selector("h1:has-text('Learn')")
    assert page.title() == "Learn · Kotidam"
    assert page.locator("nav[aria-label=Main] a[aria-current=page]").inner_text() == "Learn"
    assert page.locator(".lessons a.card").count() == 8

    # A lesson: examples in both languages, the standard quoted, and a quiz that explains.
    page.get_by_role("link", name=re.compile("Keeping outside text")).click()
    page.wait_for_selector("h2:has-text('Check your understanding')")
    assert page.locator(".compare").count() == 6, "three patterns, each in two languages"
    assert "v5.0.0-1.2.4" in page.inner_text("main")
    page.get_by_role("button", name="Check my answers").click()
    page.wait_for_selector("[role=alert]:has-text('Answer every question')")
    for question in range(3):
        page.locator(f"input[name=q{question}]").nth(1).focus()
        page.keyboard.press("Space")
    page.get_by_role("button", name="Check my answers").focus()
    page.keyboard.press("Enter")
    page.wait_for_selector(".verdict.wrong")
    assert page.locator(".verdict.right").count() == 2
    assert "2 of 3 right" in page.inner_text("main")
    page.get_by_role("link", name="Learn", exact=True).first.click()
    page.wait_for_selector("text=Quiz: 2 of 3")
    page.locator("summary:has-text('Your quiz results')").click()
    page.get_by_role("button", name="Forget my results").click()
    page.wait_for_selector("text=No results yet", state="attached")
    assert page.locator("text=Quiz: 2 of 3").count() == 0

    # An exercise shows its invented code with line numbers. Help works with no AI and offline.
    page.get_by_role("link", name=re.compile("three findings")).click()
    page.wait_for_selector("text=The scenario")
    assert '  8          "SELECT' in page.inner_text("pre.code")
    page.get_by_role("link", name="Help", exact=True).click()
    page.wait_for_selector("h2:has-text('What stays private')")
    assert "It is switched off." in page.inner_text("main")
    assert page.locator(".faq details").count() >= 6

    # A project suggests a lesson once there is a reason to.
    page.get_by_role("link", name="Projects", exact=True).click()
    page.get_by_role("button", name="Look at a sample project").click()
    page.wait_for_selector("text=Worth reading for this project")
    assert "This project uses an AI model." in page.inner_text(".lessons")

    assert session.errors == [] and session.elsewhere == []
    assert session.refused == [], "the unanswered quiz is stopped in the page, not by the server"

    # Left alone for as long as the server's idle limit, the page clears itself.
    page.wait_for_selector("h1")
    assert page.evaluate("import('/ui/api.js').then(m => m.signOutIfIdle(Date.now() + 60000))") is (
        False
    ), "not before the limit"
    assert page.evaluate("import('/ui/api.js').then(m => m.signOutIfIdle(Date.now() + 31 * 60000))")
    page.wait_for_selector("text=Open Kotidam from your terminal")
    assert page.evaluate("sessionStorage.length") == 0
    assert "Worth reading" not in page.inner_text("body"), "no project data is left on screen"


def test_review_page_brand_and_record_download(session: Session, tmp_path: Path) -> None:
    page = session.page
    # Signed out: the project's own mark, served from this computer, and its tab icon.
    page.goto(session.origin + "/")
    page.wait_for_selector("text=Open Kotidam from your terminal")
    assert page.locator("link[rel=icon]").get_attribute("href") == "/ui/favicon.svg"
    assert page.evaluate("document.querySelector('img.signin-mark').naturalWidth") > 0
    assert page.locator("a.brand svg").count() == 2, "the shield and the wordmark"

    page.goto("about:blank")  # the sign-in link differs only after the '#': load it afresh
    session.sign_in()
    page.get_by_role("button", name="Look at a sample project").click()
    page.wait_for_selector("text=Where this project stands")
    page.get_by_role("link", name="Review", exact=True).click()
    page.wait_for_selector("h1:has-text('Review')")
    assert page.title() == "Review · Sample: Notes app with an AI helper · Kotidam"
    assert page.locator(".tabs a[aria-current=page]").inner_text() == "Review"

    # With nothing scanned, the answer is "cannot say", in words and never as a pass.
    assert page.inner_text(".gate-verdict h2") == "Kotidam cannot say yet"
    waiting = page.locator("ul.checks").first
    assert "The code has been scanned" in waiting.inner_text()
    assert waiting.locator(".tag").first.inner_text() == "Cannot say yet"
    assert "not a statement of compliance" in page.inner_text(".notice")

    # A serious finding with no decision blocks, and is listed first.
    page.get_by_role("link", name="Checks on your code", exact=True).click()
    page.wait_for_selector("h1:has-text('Checks on your code')")
    page.locator("input[type=file]").set_input_files(str(RECORDED / "semgrep.sarif"))
    page.wait_for_selector("h2:has-text('Findings (4)')")
    page.get_by_role("link", name="Review", exact=True).click()
    page.wait_for_selector(".gate-verdict.fail")
    assert page.inner_text(".gate-verdict h2") == "Something blocks a release"
    first = page.locator("ul.checks").first.locator("li.check").first
    assert first.locator(".tag").inner_text() == "Blocked"
    first.locator("summary").click()
    assert "high:" in first.inner_text()

    # The record downloads, and its checksum holds.
    with page.expect_download() as waiting_for:
        page.get_by_role("button", name="Download the record (JSON)").click()
    saved = tmp_path / "record.json"
    waiting_for.value.save_as(saved)
    record = json.loads(saved.read_text(encoding="utf-8"))
    assert record["format"] == "kotidam-assurance"
    assert record["content"]["gate"]["outcome"] == "fail"
    canonical = json.dumps(record["content"], sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False)  # fmt: skip
    assert hashlib.sha256(canonical.encode()).hexdigest() == record["integrity"]["digest"]
    assert session.errors == [] and session.elsewhere == []


WCAG = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]


def _axe_source() -> str:
    """The axe-core checker, shipped inside the optional axe-playwright-python package."""
    try:
        package: Any = importlib.import_module("axe_playwright_python")
    except ImportError:
        _unavailable("the optional 'browser' dependency group is not installed")
    return (Path(package.__file__).parent / "axe.min.js").read_text(encoding="utf-8")


def test_every_page_passes_automated_accessibility_checks_in_both_themes(
    session: Session,
) -> None:
    """Machine-checkable WCAG 2.2 A and AA rules. This is not a screen-reader review."""
    page, axe = session.page, _axe_source()
    problems: list[str] = []

    def check(name: str) -> None:
        for theme in ("Light", "Dark"):
            toggle = page.get_by_role("button", name=theme, exact=True)
            if toggle.count():
                toggle.click()
                page.wait_for_timeout(300)  # colours fade for a moment after a switch
            page.evaluate(axe)
            found = page.evaluate(
                "tags => axe.run(document, {runOnly: {type: 'tag', values: tags},"
                " resultTypes: ['violations']}).then(r => r.violations)",
                WCAG,
            )
            for violation in found:
                where = "; ".join(
                    " ".join(n["target"]) + " " + n["html"][:300] for n in violation["nodes"][:4]
                )
                problems.append(f"{name} ({theme.lower()}): {violation['id']} at {where}")

    page.goto(session.origin + "/")
    page.wait_for_selector("text=Open Kotidam from your terminal")
    check("signed out")
    page.goto("about:blank")
    session.sign_in()
    check("projects, empty")
    page.get_by_role("link", name="Start a new project").click()
    page.wait_for_selector("h1")
    check("new project")
    page.goto(session.origin + "/#/")
    page.get_by_role("button", name="Look at a sample project").click()
    page.wait_for_selector("text=Worth reading for this project")
    check("project overview")
    project = re.search(r"#/p/([0-9a-f-]{36})", page.url)
    assert project, page.url
    for part, ready in (
        ("requirements", "h1"),
        ("design", "h1"),
        ("checks", "h1"),
        ("review", "h1"),
    ):
        page.goto(f"{session.origin}/#/p/{project.group(1)}/{part}")
        page.wait_for_selector(f"main {ready}")
        page.wait_for_load_state("networkidle")
        check(part)
    page.goto(f"{session.origin}/#/p/{project.group(1)}/design")
    page.get_by_role("button", name=re.compile("Application with an AI assistant")).click()
    page.wait_for_selector("svg.diagram g.part")
    check("design editor")
    page.locator('svg.diagram g.flow[data-id="f-prompt"]').focus()
    page.keyboard.press("Enter")
    check("design editor, arrow selected")
    page.goto(session.origin + "/#/learn")
    page.wait_for_selector(".lessons a.card")
    check("learn")
    page.get_by_role("link", name=re.compile("Keeping outside text")).click()
    page.wait_for_selector("h2:has-text('Check your understanding')")
    check("lesson")
    page.goto(session.origin + "/#/help")
    page.wait_for_selector("h2:has-text('What stays private')")
    check("help")

    assert problems == [], "\n".join(problems)
    assert session.errors == [] and session.elsewhere == []
