"""End-to-end tests: the web page in a real browser (Chromium, via Playwright).

They start the app with Uvicorn in a separate process, using the console email
backend, and read each OTP code from the server's output. Run them with::

    pip install -r requirements-e2e.txt
    playwright install chromium
    pytest -m e2e

If a test fails, a screenshot and the server log are saved in the folder named
by ``E2E_ARTIFACTS`` (``e2e-artifacts`` by default).
"""

import os
import re
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

pytest.importorskip("playwright", reason="needs Playwright: pip install -r requirements-e2e.txt")
from playwright.sync_api import Page, expect, sync_playwright  # noqa: E402

pytestmark = pytest.mark.e2e

ROOT = Path(__file__).resolve().parents[2]
ARTIFACTS = Path(os.environ.get("E2E_ARTIFACTS", ROOT / "e2e-artifacts"))
PASSWORD = "Secure123"


def _free_port() -> int:
    """A free TCP port on localhost."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    """The app running in a Uvicorn subprocess."""

    def __init__(self, workdir: Path) -> None:
        """Starts Uvicorn and waits until /health answers."""
        self.port = _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.log_path = workdir / "server.log"
        env = dict(
            os.environ,
            ENVIRONMENT="development",
            EMAIL_BACKEND="console",
            SECRET_KEY="e2e-test-key-0123456789abcdefghijklmnop",
            DATABASE_URL=f"sqlite:///{workdir / 'e2e.db'}",
            ACCESS_TOKEN_EXPIRE_MINUTES="2",  # short, so the expiry warning shows at once
        )
        self._log = open(self.log_path, "w")
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(self.port)],
            cwd=ROOT, env=env, stdout=self._log, stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 20
        while True:
            try:
                urllib.request.urlopen(self.url + "/health", timeout=1)
                return
            except OSError:
                if time.monotonic() > deadline or self.proc.poll() is not None:
                    self.stop()
                    raise RuntimeError("The server didn't start:\n" + self.log_path.read_text())
                time.sleep(0.2)

    def last_code(self) -> str:
        """The latest OTP code printed by the console email backend."""
        for _ in range(50):
            codes = re.findall(r"verification code is: (\d{6})", self.log_path.read_text())
            if codes:
                return codes[-1]
            time.sleep(0.1)
        raise AssertionError("No OTP code in the server output")

    def stop(self) -> None:
        """Stops Uvicorn."""
        self.proc.terminate()
        self.proc.wait(timeout=10)
        self._log.close()


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    """One app server for every test in this file."""
    srv = Server(tmp_path_factory.mktemp("e2e"))
    yield srv
    srv.stop()


@pytest.fixture(scope="module")
def browser():
    """A headless Chromium."""
    with sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


@pytest.fixture
def page(browser, server, request):
    """A fresh page with a controllable clock. Saves evidence if the test fails."""
    context = browser.new_context(viewport={"width": 1280, "height": 860})
    pg = context.new_page()
    js_errors: list[str] = []
    pg.on("pageerror", lambda e: js_errors.append(str(e)))
    pg.clock.install()
    pg.goto(server.url)
    yield pg
    failed = getattr(request.node, "rep_call", None) is not None and request.node.rep_call.failed
    if failed:
        ARTIFACTS.mkdir(parents=True, exist_ok=True)
        pg.screenshot(path=str(ARTIFACTS / f"{request.node.name}.png"), full_page=True)
        (ARTIFACTS / "server.log").write_text(server.log_path.read_text())
    context.close()
    assert not js_errors, f"JavaScript errors on the page: {js_errors}"


def type_code(page: Page, code: str) -> None:
    """Types a code into the six OTP boxes."""
    page.locator("#otp input").first.click()
    page.keyboard.type(code)


def register(page: Page, name: str, email: str, password: str = PASSWORD) -> None:
    """Fills in and sends the sign-up form."""
    page.click("#tab-register")
    page.fill("#form-register [name=full_name]", name)
    page.fill("#form-register [name=email]", email)
    page.fill("#form-register [name=password]", password)
    page.click("#form-register button[type=submit]")


# ---------- Tests ----------

def test_sign_up_form_checks_fields_before_sending(page: Page):
    """Empty and weak values get errors under each field; typing clears them."""
    page.click("#tab-register")
    page.click("#form-register button[type=submit]")
    expect(page.locator("#form-register .field-error:not(:empty)")).to_have_count(3)

    page.fill("#form-register [name=full_name]", "Ana Torres")
    page.fill("#form-register [name=email]", "checks@example.com")
    page.fill("#form-register [name=password]", "abcdefgh")
    page.click("#form-register button[type=submit]")
    expect(page.locator("#err-form-register-password")).to_have_text("Use at least one letter and one number.")

    password = page.locator("#form-register [name=password]")
    password.fill("Secure123")
    expect(page.locator("#err-form-register-password")).to_have_text("")
    expect(password).not_to_have_attribute("aria-invalid", "true")

    page.click("#form-register .pw button")
    expect(password).to_have_attribute("type", "text")
    page.click("#form-register .pw button")
    expect(password).to_have_attribute("type", "password")


def test_tabs_switch_with_arrow_keys(page: Page):
    """The Sign in / Create account tabs follow the keyboard pattern for tabs."""
    page.focus("#tab-login")
    page.keyboard.press("ArrowRight")
    expect(page.locator("#tab-register")).to_be_focused()
    expect(page.locator("#form-register")).to_be_visible()
    page.keyboard.press("Home")
    expect(page.locator("#tab-login")).to_be_focused()
    expect(page.locator("#form-login")).to_be_visible()


def test_full_sign_in_flow(page: Page, server: Server):
    """Sign-up -> code step -> wrong code -> sign in again -> right code -> session -> expiry."""
    email = "flow@example.com"

    # Sign-up signs in at once and goes to the code step.
    register(page, "Ana Torres", email)
    expect(page.locator("#view-code")).to_be_visible()
    expect(page.locator("#dev-banner")).to_be_visible()
    expect(page.locator("#otp-expiry")).to_have_text(re.compile(r"^1[45]:\d\d$"))
    code = server.last_code()

    # A wrong code: an alert that mentions the attempt limit.
    type_code(page, "000000" if code != "000000" else "111111")
    notice = page.locator("#notice")
    expect(notice).to_have_class(re.compile("error"))
    expect(notice).to_have_attribute("role", "alert")
    expect(notice).to_contain_text("wrong tries")

    # Signing in again within the cooldown goes back to the same code.
    page.click("#btn-back")
    page.fill("#form-login [name=email]", email)
    page.fill("#form-login [name=password]", PASSWORD)
    page.click("#form-login button[type=submit]")
    expect(page.locator("#view-code")).to_be_visible()
    expect(notice).to_contain_text("already sent")
    expect(page.locator("#btn-resend")).to_be_disabled()

    # The right code opens the session.
    type_code(page, code)
    expect(page.locator("#view-session")).to_be_visible()
    expect(page.locator("#p-name")).to_have_text("Ana Torres")
    expect(page.locator("#expiry-warning")).to_be_visible()  # the token lasts 2 minutes

    # The request log hides passwords and shortens the token.
    reg = page.locator("#log li", has_text="/auth/register")
    reg.locator("summary").click()
    expect(reg.locator("pre")).to_contain_text("••••")
    expect(reg.locator("pre")).not_to_contain_text(PASSWORD)
    verify = page.locator("#log li", has_text="/auth/verify-otp").filter(has_text="200")
    verify.locator("summary").click()
    expect(verify.locator("pre")).to_contain_text("…")

    # "Stay signed in" renews the token.
    page.click("#btn-stay")
    expect(notice).to_contain_text("renewed")

    # A wrong current password is shown under its field.
    page.click("text=Change password")
    page.fill("#form-password [name=current_password]", "Wrong1234")
    page.fill("#form-password [name=new_password]", "Better456")
    page.click("#form-password button[type=submit]")
    expect(page.locator("#err-form-password-current_password")).to_contain_text("current password")

    # When the token runs out, the page signs out.
    page.clock.fast_forward("03:00")
    expect(page.locator("#view-auth")).to_be_visible()
    expect(notice).to_contain_text("session ended")
