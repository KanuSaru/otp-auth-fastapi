"""Tests de integración: peticiones HTTP reales contra la app completa."""

from app.config import settings
from app.services import email_service
from tests.conftest import EMAIL, PASSWORD, login_and_get_token, register


def auth(token: str) -> dict:
    """Header Authorization para un token."""
    return {"Authorization": f"Bearer {token}"}


# ---------- Flujo completo ----------

def test_full_flow_register_login_otp_profile(client, outbox):
    """Registro -> login -> llega OTP -> verify -> perfil protegido."""
    r = register(client)
    assert r.status_code == 201
    body = r.json()
    assert body["email"] == EMAIL
    assert "password" not in body and "password_hash" not in body

    r = client.post("/auth/login", json={"email": EMAIL, "password": PASSWORD})
    assert r.status_code == 200
    assert len(outbox) == 1 and outbox[0]["to"] == EMAIL

    r = client.post("/auth/verify-otp", json={"email": EMAIL, "code": outbox[0]["code"]})
    assert r.status_code == 200
    token = r.json()["access_token"]
    assert r.json()["token_type"] == "bearer"

    r = client.get("/users/profile", headers=auth(token))
    assert r.status_code == 200
    assert r.json()["full_name"] == "Erick Donado"


# ---------- Registro ----------

def test_register_duplicate_email_returns_409(client):
    """No se puede registrar dos veces el mismo correo (ni cambiando mayúsculas)."""
    assert register(client).status_code == 201
    assert register(client, email=EMAIL.upper()).status_code == 409


def test_register_invalid_data_returns_422_without_echoing_password(client):
    """Errores de validación sin devolver la contraseña enviada."""
    r = client.post("/auth/register", json={"email": "malo", "password": "MiClave999", "full_name": "A"})
    assert r.status_code == 422
    assert "MiClave999" not in r.text


# ---------- Login y OTP ----------

def test_login_wrong_password_and_unknown_email_look_the_same(client, outbox):
    """Ambos casos responden 401 con el mismo mensaje y no envían correo."""
    register(client)
    r1 = client.post("/auth/login", json={"email": EMAIL, "password": "Incorrecta1"})
    r2 = client.post("/auth/login", json={"email": "nadie@example.com", "password": "Incorrecta1"})
    assert r1.status_code == r2.status_code == 401
    assert r1.json() == r2.json()
    assert outbox == []


def test_wrong_otp_returns_401(client, outbox):
    """Un código incorrecto no entrega token."""
    register(client)
    client.post("/auth/login", json={"email": EMAIL, "password": PASSWORD})
    wrong = "000000" if outbox[0]["code"] != "000000" else "111111"
    r = client.post("/auth/verify-otp", json={"email": EMAIL, "code": wrong})
    assert r.status_code == 401


def test_resend_otp_replaces_previous_code(client, outbox):
    """El reenvío manda un código nuevo y el anterior deja de servir."""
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
    """Sin login previo no se envía nada, pero la respuesta es la misma (200)."""
    register(client)
    r = client.post("/auth/resend-otp", json={"email": EMAIL})
    assert r.status_code == 200
    assert outbox == []


def test_login_cooldown_between_codes(client, outbox, monkeypatch):
    """Pedir un segundo código de inmediato responde 429."""
    monkeypatch.setattr(settings, "otp_resend_cooldown_seconds", 60)
    register(client)
    assert client.post("/auth/login", json={"email": EMAIL, "password": PASSWORD}).status_code == 200
    r = client.post("/auth/login", json={"email": EMAIL, "password": PASSWORD})
    assert r.status_code == 429
    assert "Retry-After" in r.headers


def test_email_failure_returns_503(client, monkeypatch):
    """Si el correo no sale, se responde 503 y se puede reintentar."""
    def broken_send(*_args, **_kwargs):
        """Simula un servidor de correo caído."""
        raise email_service.EmailDeliveryError("SMTP caído")

    monkeypatch.setattr(email_service, "send_otp_email", broken_send)
    register(client)
    r = client.post("/auth/login", json={"email": EMAIL, "password": PASSWORD})
    assert r.status_code == 503


# ---------- Rutas protegidas, refresh y logout ----------

def test_protected_route_requires_valid_token(client):
    """Sin token, con token basura o con esquema incorrecto: 401."""
    assert client.get("/users/profile").status_code == 401
    assert client.get("/users/profile", headers=auth("no.es.un.jwt")).status_code == 401
    assert client.get("/users/profile", headers={"Authorization": "Basic abc"}).status_code == 401


def test_logout_revokes_token(client, token):
    """Después del logout el mismo token ya no sirve."""
    assert client.post("/auth/logout", headers=auth(token)).status_code == 200
    r = client.get("/users/profile", headers=auth(token))
    assert r.status_code == 401


def test_refresh_returns_new_token_and_revokes_old(client, token):
    """El refresh entrega otro token y el anterior queda revocado."""
    r = client.post("/auth/refresh", headers=auth(token))
    assert r.status_code == 200
    new_token = r.json()["access_token"]
    assert new_token != token
    assert client.get("/users/profile", headers=auth(new_token)).status_code == 200
    assert client.get("/users/profile", headers=auth(token)).status_code == 401


# ---------- Perfil ----------

def test_update_profile_name_and_password(client, outbox, token):
    """Se puede cambiar el nombre; la contraseña exige la actual."""
    r = client.put("/users/profile", headers=auth(token), json={"full_name": "Erick F. Donado"})
    assert r.status_code == 200 and r.json()["full_name"] == "Erick F. Donado"

    r = client.put("/users/profile", headers=auth(token), json={"current_password": "Mala1234", "new_password": "NuevaClave456"})
    assert r.status_code == 400

    r = client.put("/users/profile", headers=auth(token), json={"current_password": PASSWORD, "new_password": "NuevaClave456"})
    assert r.status_code == 200

    # La nueva contraseña funciona para iniciar sesión.
    assert login_and_get_token(client, outbox, password="NuevaClave456")


# ---------- Página web ----------

def test_home_page_is_served(client):
    """La raíz entrega la página HTML y /info los datos de la API."""
    r = client.get("/")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert "Acceso con código" in r.text
    assert client.get("/info").json()["docs"] == "/docs"


# ---------- Rate limiting ----------

def test_login_rate_limit_returns_429(client):
    """Más de 5 intentos de login por minuto desde la misma IP: 429."""
    statuses = [
        client.post("/auth/login", json={"email": EMAIL, "password": "Incorrecta1"}).status_code for _ in range(6)
    ]
    assert statuses[:5] == [401] * 5
    assert statuses[5] == 429
