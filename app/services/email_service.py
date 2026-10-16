"""Envío de correos con el código OTP.

Backends disponibles (variable ``EMAIL_BACKEND``):

* ``smtp``: usa ``smtplib`` de la librería estándar (lo que pide el parcial).
  Sirve con Gmail (contraseña de aplicación) o con cualquier relay SMTP.
* ``brevo_api``: envía por HTTPS a la API de Brevo. Útil en hostings
  gratuitos que bloquean los puertos SMTP (Render free, Railway Hobby).
* ``console``: escribe el correo en consola. Solo para desarrollo local;
  la app se niega a arrancar con este backend en producción.
"""

import html as html_lib
import logging
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr

import httpx

from app.config import settings

logger = logging.getLogger(__name__)

BREVO_URL = "https://api.brevo.com/v3/smtp/email"


class EmailDeliveryError(Exception):
    """El correo no se pudo entregar al servidor de envío."""


def _mask_email(email: str) -> str:
    """Oculta parte del correo para los logs: erick@x.com -> e***@x.com."""
    user, _, domain = email.partition("@")
    return f"{user[:1]}***@{domain}"


def build_otp_content(full_name: str, code: str) -> tuple[str, str, str]:
    """Arma asunto, texto plano y HTML del correo con el OTP."""
    minutes = settings.otp_expire_minutes
    safe_name = html_lib.escape(full_name)  # evita inyectar HTML con el nombre del usuario
    subject = f"Tu código de verificación: {code}"
    text = (
        f"Hola {full_name},\n\n"
        f"Tu código de verificación es: {code}\n\n"
        f"Es válido por {minutes} minutos y solo puede usarse una vez.\n"
        "Si no intentaste iniciar sesión, ignora este correo y cambia tu contraseña.\n"
    )
    html = f"""\
<div style="font-family:Arial,sans-serif;max-width:480px;margin:auto">
  <h2 style="color:#1f2937">Hola {safe_name},</h2>
  <p>Tu código de verificación es:</p>
  <p style="font-size:32px;font-weight:bold;letter-spacing:8px;color:#2563eb">{code}</p>
  <p>Es válido por <strong>{minutes} minutos</strong> y solo puede usarse una vez.</p>
  <p style="color:#6b7280;font-size:12px">Si no intentaste iniciar sesión, ignora este correo.</p>
</div>"""
    return subject, text, html


def _send_smtp(to_email: str, subject: str, text: str, html: str) -> None:
    """Envía el correo con smtplib (STARTTLS en 587 o SSL en 465)."""
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = formataddr((settings.email_from_name, settings.email_from))
    msg["To"] = to_email
    msg.set_content(text)
    msg.add_alternative(html, subtype="html")

    context = ssl.create_default_context()
    if settings.smtp_use_ssl:
        server = smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=settings.smtp_timeout, context=context)
    else:
        server = smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=settings.smtp_timeout)
    with server:
        if not settings.smtp_use_ssl:
            server.starttls(context=context)
        if settings.smtp_user:
            server.login(settings.smtp_user, settings.smtp_password)
        server.send_message(msg)


def _send_brevo_api(to_email: str, full_name: str, subject: str, text: str, html: str) -> None:
    """Envía el correo con la API HTTPS de Brevo (puerto 443)."""
    response = httpx.post(
        BREVO_URL,
        headers={"api-key": settings.brevo_api_key, "accept": "application/json"},
        json={
            "sender": {"name": settings.email_from_name, "email": settings.email_from},
            "to": [{"email": to_email, "name": full_name}],
            "subject": subject,
            "textContent": text,
            "htmlContent": html,
        },
        timeout=settings.smtp_timeout,
    )
    if response.status_code >= 400:
        raise EmailDeliveryError(f"Brevo respondió {response.status_code}")


def send_otp_email(to_email: str, full_name: str, code: str) -> None:
    """Envía el OTP al usuario con el backend configurado.

    Raises:
        EmailDeliveryError: si el envío falla. El detalle técnico va al log,
        pero nunca el código OTP ni el correo completo.
    """
    subject, text, html = build_otp_content(full_name, code)
    backend = settings.email_backend
    try:
        if backend == "smtp":
            _send_smtp(to_email, subject, text, html)
        elif backend == "brevo_api":
            _send_brevo_api(to_email, full_name, subject, text, html)
        else:
            # Solo desarrollo: muestra el código en consola para probar sin correo.
            print(f"\n[EMAIL console] Para: {to_email}\n{text}", flush=True)
    except EmailDeliveryError:
        logger.error("Fallo al enviar OTP a %s (backend=%s)", _mask_email(to_email), backend)
        raise
    except (smtplib.SMTPException, OSError, httpx.HTTPError) as exc:
        logger.error(
            "Fallo al enviar OTP a %s (backend=%s): %s", _mask_email(to_email), backend, type(exc).__name__
        )
        raise EmailDeliveryError("No se pudo enviar el correo") from exc

    logger.info("OTP enviado a %s (backend=%s)", _mask_email(to_email), backend)
