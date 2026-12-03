"""Sends the email with the OTP code.

Backends (``EMAIL_BACKEND`` variable):

* ``smtp``: uses the standard library's ``smtplib`` (what the assignment asks
  for). Works with Gmail (an app password) or any SMTP relay.
* ``brevo_api``: sends over HTTPS to Brevo's API. Useful on free hosts that
  block SMTP ports, such as Railway.
* ``console``: writes the email to the console. Local development only; the
  app refuses to start with this backend in production.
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
    """The email couldn't be handed to the sending server."""


def _mask_email(email: str) -> str:
    """Hides part of the email for the logs: erick@x.com -> e***@x.com."""
    user, _, domain = email.partition("@")
    return f"{user[:1]}***@{domain}"


def build_otp_content(full_name: str, code: str) -> tuple[str, str, str]:
    """Builds the OTP email's subject, plain text and HTML."""
    minutes = settings.otp_expire_minutes
    safe_name = html_lib.escape(full_name)  # stops HTML injection through the user's name
    subject = f"Your verification code: {code}"
    text = (
        f"Hi {full_name},\n\n"
        f"Your verification code is: {code}\n\n"
        f"It's valid for {minutes} minutes and can only be used once.\n"
        "If you didn't try to sign in, ignore this email and change your password.\n"
    )
    # Same palette as the web page (sage, pine, brass). Inline styles only:
    # most email clients ignore <style> blocks.
    html = f"""\
<div style="background:#EEF3F1;padding:24px 12px;font-family:Helvetica,Arial,sans-serif;color:#13261F">
  <div style="max-width:440px;margin:0 auto;background:#FFFFFF;border:1px solid #D3DFDA;border-radius:16px;padding:28px">
    <p style="margin:0 0 4px;font-size:13px;font-weight:bold;color:#1F6F5C;text-transform:uppercase;letter-spacing:1px">Sign-in code</p>
    <h2 style="margin:0 0 16px;font-size:22px">Hi {safe_name},</h2>
    <p style="margin:0 0 12px">Enter this code to finish signing in:</p>
    <p style="margin:0 0 16px;padding:14px 0;background:#FBF1D8;border:2px solid #E3B23C;border-radius:12px;text-align:center;font:bold 34px/1 'Courier New',monospace;letter-spacing:10px">{code}</p>
    <p style="margin:0 0 20px">It's valid for <strong>{minutes} minutes</strong> and works only once.</p>
    <p style="margin:0;padding-top:16px;border-top:1px solid #D3DFDA;color:#5B6F67;font-size:13px">If you didn't try to sign in, someone may know your password: ignore this email and change it.</p>
  </div>
</div>"""
    return subject, text, html


def _send_smtp(to_email: str, subject: str, text: str, html: str) -> None:
    """Sends the email with smtplib (STARTTLS on 587 or SSL on 465)."""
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
    """Sends the email with Brevo's HTTPS API (port 443)."""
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
        raise EmailDeliveryError(f"Brevo answered {response.status_code}")


def send_otp_email(to_email: str, full_name: str, code: str) -> None:
    """Sends the OTP to the user with the configured backend.

    Raises:
        EmailDeliveryError: if sending fails. The technical detail goes to the
        log, but never the OTP code or the full email address.
    """
    subject, text, html = build_otp_content(full_name, code)
    backend = settings.email_backend
    try:
        if backend == "smtp":
            _send_smtp(to_email, subject, text, html)
        elif backend == "brevo_api":
            _send_brevo_api(to_email, full_name, subject, text, html)
        else:
            # Development only: shows the code in the console to test without email.
            print(f"\n[EMAIL console] To: {to_email}\n{text}", flush=True)
    except EmailDeliveryError:
        logger.error("Failed to send OTP to %s (backend=%s)", _mask_email(to_email), backend)
        raise
    except (smtplib.SMTPException, OSError, httpx.HTTPError) as exc:
        logger.error(
            "Failed to send OTP to %s (backend=%s): %s", _mask_email(to_email), backend, type(exc).__name__
        )
        raise EmailDeliveryError("The email couldn't be sent") from exc

    logger.info("OTP sent to %s (backend=%s)", _mask_email(to_email), backend)
