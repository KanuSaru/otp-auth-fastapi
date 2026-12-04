"""Integration tests: real HTTP requests against the whole app."""

from app.config import settings
from app.services import email_service
from tests.conftest import EMAIL, PASSWORD, login_and_get_token, register


def auth(token: str) -> dict:
    """Authorization header for a token."""
    return {"Authorization": f"Bearer {token}"}


# ---------- Full flow ----------

def test_full_flow_register_login_otp_profile(client, outbox):
    """Register -> login -> OTP arrives -> verify -> protected profile."""
    r = register(client)
    assert r.status_code == 201
    body = r.json()
    assert body["email"] == EMAIL
    assert "password" not in body and "password_hash" not in body

    r = client.post("/auth/login", json={"email": EMAIL, "password": PASSWORD})
    assert r.status_code == 200
    assert r.json()["expires_in"] == settings.otp_expire_minutes * 60
    assert r.json()["resend_after"] == settings.otp_resend_cooldown_seconds
    assert len(outbox) == 1 and outbox[0]["to"] == EMAIL

    r = client.post("/auth/verify-otp", json={"email": EMAIL, "code": outbox[0]["code"]})
    assert r.status_code == 200
    token = r.json()["access_token"]
    assert r.json()["token_type"] == "bearer"

    r = client.get("/users/profile", headers=auth(token))
    assert r.status_code == 200
    assert r.json()["full_name"] == "Erick Donado"


# ---------- Registration ----------

def test_register_duplicate_email_returns_409(client):
    """The same email can't register twice (not even with different capitals)."""
    assert register(client).status_code == 201
    assert register(client, email=EMAIL.upper()).status_code == 409


def test_register_invalid_data_returns_422_without_echoing_password(client):
    """Validation errors don't echo the password sent."""
    r = client.post("/auth/register", json={"email": "bad", "password": "MyPass999", "full_name": "A"})
    assert r.status_code == 422
    assert "MyPass999" not in r.text


# ---------- Login and OTP ----------

def test_login_wrong_password_and_unknown_email_look_the_same(client, outbox):
    """Both cases answer 401 with the same message and send no email."""
    register(client)
    r1 = client.post("/auth/login", json={"email": EMAIL, "password": "WrongPass1"})
    r2 = client.post("/auth/login", json={"email": "nobody@example.com", "password": "WrongPass1"})
    assert r1.status_code == r2.status_code == 401
    assert r1.json() == r2.json()
    assert outbox == []


def test_wrong_otp_returns_401(client, outbox):
    """A wrong code returns no token."""
    register(client)
    client.post("/auth/login", json={"email": EMAIL, "password": PASSWORD})
    wrong = "000000" if outbox[0]["code"] != "000000" else "111111"
    r = client.post("/auth/verify-otp", json={"email": EMAIL, "code": wrong})
    assert r.status_code == 401


def test_resend_otp_replaces_previous_code(client, outbox):
    """Resending sends a new code and the old one stops working."""
    register(client)
    client.post("/auth/login", json={"email": EMAIL, "password": PASSWORD})
    first = outbox[-1]["code"]

    r = client.post("/auth/resend-otp", json={"email": EMAIL})
    assert r.status_code == 200
    assert len(outbox) == 2
    second = outbox[-1]["code"]

    if first != second:
        assert client.post("/auth/verify-otp", json={"email": EMAIL, "code": first}).status_code == 401
    assert client.post("/auth/verify-otp", json={"email": EMAIL, "code": second}).status_code == 200


def test_resend_otp_without_pending_login_sends_nothing(client, outbox):
    """Without a prior login nothing is sent, but the answer is the same (200)."""
    register(client)
    r = client.post("/auth/resend-otp", json={"email": EMAIL})
    assert r.status_code == 200
    assert outbox == []


def test_login_cooldown_between_codes(client, outbox, monkeypatch):
    """Asking for a second code right away answers 429."""
    monkeypatch.setattr(settings, "otp_resend_cooldown_seconds", 60)
    register(client)
    assert client.post("/auth/login", json={"email": EMAIL, "password": PASSWORD}).status_code == 200
    r = client.post("/auth/login", json={"email": EMAIL, "password": PASSWORD})
    assert r.status_code == 429
    assert "Retry-After" in r.headers
    # The page uses this header to go to the code step: the first code still works.
    assert r.headers["X-OTP-Pending"] == "true"


def test_ip_rate_limit_does_not_claim_a_pending_code(client):
    """The per-IP limit's 429 has no X-OTP-Pending header (no password was checked)."""
    for _ in range(5):
        client.post("/auth/login", json={"email": EMAIL, "password": "WrongPass1"})
    r = client.post("/auth/login", json={"email": EMAIL, "password": "WrongPass1"})
    assert r.status_code == 429
    assert "X-OTP-Pending" not in r.headers


def test_email_failure_returns_503(client, monkeypatch):
    """If the email doesn't go out, the answer is 503."""
    def broken_send(*_args, **_kwargs):
        """Simulates a mail server that is down."""
        raise email_service.EmailDeliveryError("SMTP down")

    monkeypatch.setattr(email_service, "send_otp_email", broken_send)
    register(client)
    r = client.post("/auth/login", json={"email": EMAIL, "password": PASSWORD})
    assert r.status_code == 503


# ---------- Protected routes, refresh and logout ----------

def test_protected_route_requires_valid_token(client):
    """No token, a garbage token or the wrong scheme: 401."""
    assert client.get("/users/profile").status_code == 401
    assert client.get("/users/profile", headers=auth("not.a.jwt")).status_code == 401
    assert client.get("/users/profile", headers={"Authorization": "Basic abc"}).status_code == 401


def test_logout_revokes_token(client, token):
    """After logout the same token no longer works."""
    assert client.post("/auth/logout", headers=auth(token)).status_code == 200
    r = client.get("/users/profile", headers=auth(token))
    assert r.status_code == 401


def test_refresh_returns_new_token_and_revokes_old(client, token):
    """Refresh returns a new token and revokes the old one."""
    r = client.post("/auth/refresh", headers=auth(token))
    assert r.status_code == 200
    new_token = r.json()["access_token"]
    assert new_token != token
    assert client.get("/users/profile", headers=auth(new_token)).status_code == 200
    assert client.get("/users/profile", headers=auth(token)).status_code == 401


# ---------- Profile ----------

def test_update_profile_name_and_password(client, outbox, token):
    """The name can be changed; the password needs the current one."""
    r = client.put("/users/profile", headers=auth(token), json={"full_name": "Erick F. Donado"})
    assert r.status_code == 200 and r.json()["full_name"] == "Erick F. Donado"

    r = client.put("/users/profile", headers=auth(token), json={"current_password": "Wrong1234", "new_password": "NewPassword456"})
    assert r.status_code == 400

    r = client.put("/users/profile", headers=auth(token), json={"current_password": PASSWORD, "new_password": "NewPassword456"})
    assert r.status_code == 200

    # The new password works to sign in.
    assert login_and_get_token(client, outbox, password="NewPassword456")


# ---------- Web page ----------

def test_home_page_is_served(client):
    """The root serves the HTML page and /info the API details."""
    r = client.get("/")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert "Sign in with a code" in r.text
    info = client.get("/info").json()
    assert info["docs"] == "/docs"
    assert info["otp"]["expires_in"] == settings.otp_expire_minutes * 60
    assert info["otp_in_console"] is True  # the tests use the console backend


def test_fonts_are_served_by_the_app(client):
    """The page's fonts come from /static, not from an outside service."""
    page = client.get("/").text
    assert "fonts.googleapis.com" not in page
    r = client.get("/static/fonts/schibsted-grotesk-latin.woff2")
    assert r.status_code == 200 and r.content[:4] == b"wOF2"


# ---------- Rate limiting ----------

def test_login_rate_limit_returns_429(client):
    """More than 5 login attempts per minute from the same IP: 429."""
    statuses = [
        client.post("/auth/login", json={"email": EMAIL, "password": "WrongPass1"}).status_code for _ in range(6)
    ]
    assert statuses[:5] == [401] * 5
    assert statuses[5] == 429


def _login_statuses(client, forwarded_for_values):
    """Sends one wrong login per X-Forwarded-For value and returns the status codes."""
    return [
        client.post(
            "/auth/login",
            json={"email": EMAIL, "password": "WrongPass1"},
            headers={"X-Forwarded-For": value},
        ).status_code
        for value in forwarded_for_values
    ]


def test_rate_limit_ignores_spoofed_forwarded_for_entries(client, monkeypatch):
    """Behind one proxy, only the last X-Forwarded-For entry counts: forged leading entries share its bucket."""
    monkeypatch.setattr(settings, "trusted_proxy_hops", 1)
    spoofed = [f"10.0.0.{i}, 203.0.113.7" for i in range(6)]
    statuses = _login_statuses(client, spoofed)
    assert statuses[:5] == [401] * 5
    assert statuses[5] == 429
    # Another client (a different last entry) has its own bucket.
    assert _login_statuses(client, ["10.0.0.1, 198.51.100.9"]) == [401]


def test_rate_limit_without_proxy_ignores_forwarded_for(client, monkeypatch):
    """With TRUSTED_PROXY_HOPS=0 the header is ignored and the connection's IP is used."""
    monkeypatch.setattr(settings, "trusted_proxy_hops", 0)
    statuses = _login_statuses(client, [f"203.0.113.{i}" for i in range(6)])
    assert statuses[:5] == [401] * 5
    assert statuses[5] == 429
