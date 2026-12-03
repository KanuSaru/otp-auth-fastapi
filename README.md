# Two-step authentication with OTP codes — FastAPI

[![tests](https://github.com/KanuSaru/otp-auth-fastapi/actions/workflows/tests.yml/badge.svg)](https://github.com/KanuSaru/otp-auth-fastapi/actions/workflows/tests.yml)

English · [Español](README.es.md)

The user signs in with an email and password, receives a **6-digit OTP code** by email (valid for 15 minutes) and, once it's verified, gets a **JWT** for the protected routes.

**Full technical report (in Spanish):** [`docs/Informe-Parcial-OTP-FastAPI.pdf`](docs/Informe-Parcial-OTP-FastAPI.pdf)

| | |
|---|---|
| Author | Erick Fabián Donado Fonseca |
| Course | Software Development — midterm project |
| Instructor | Rafael Bladimir Pérez Meriño |
| University | Universidad Simón Bolívar, Barranquilla |

**Stack:** FastAPI · SQLAlchemy · SQLite · PyOTP · bcrypt · PyJWT · smtplib / Brevo · pytest · Uvicorn · Railway

The report covers the architecture, data model, implementation, security measures, tests, deployment and evidence that it works. It was submitted in Spanish; the code, web page and API messages were switched to English afterwards, so its screenshots show the Spanish version.

## Security

- **Passwords** are hashed with bcrypt. Ones longer than bcrypt's 72-byte limit are rejected rather than silently cut.
- **OTP codes** are stored as an HMAC keyed with `SECRET_KEY`, never in plain text. Each works once, expires after 15 minutes, and is cancelled after 5 wrong tries; a new code invalidates the previous one.
- **Sign-in doesn't reveal accounts:** an unknown email and a wrong password get the same answer and take the same time, and a resend request gets the same answer whether or not the email has an account. (Registration does say when an email is already taken.)
- **Sessions** store a SHA-256 of each JWT, so logout and refresh truly revoke a token before it expires. Changing the password closes the user's other sessions.
- **Rate limits** per IP and route on sign-up, sign-in, OTP checks and resends, plus a 60-second wait between codes.
- **Validation errors** never echo the submitted values, and unexpected errors return a generic 500.

## Run it locally

Needs Python 3.10 or later.

```bash
git clone https://github.com/KanuSaru/otp-auth-fastapi.git
cd otp-auth-fastapi

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env               # Windows: copy .env.example .env
```

In `.env`, set your own `SECRET_KEY`:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

With `EMAIL_BACKEND=console` the OTP code is printed in the terminal, so you can try it without setting up email. The Gmail and Brevo options are explained in `.env.example`.

```bash
uvicorn app.main:app --reload
```

- http://127.0.0.1:8000: web page (sign-up, sign-in, code and profile)
- http://127.0.0.1:8000/docs: interactive docs (Swagger)

## Tests

```bash
pytest
```

29 tests: 14 unit and 15 integration. They use an in-memory database and send no real email. GitHub Actions runs them on every push with Python 3.10, 3.12 and 3.13.

## Endpoints

| Method | Route | Description | Auth |
|---|---|---|---|
| POST | `/auth/register` | Register a user | No |
| POST | `/auth/login` | Check the password and send an OTP | No |
| POST | `/auth/verify-otp` | Check the OTP and get a JWT | No |
| POST | `/auth/resend-otp` | Resend the OTP | No |
| POST | `/auth/refresh` | Renew the JWT (revokes the current one) | Yes |
| POST | `/auth/logout` | Sign out and revoke the token | Yes |
| GET | `/users/profile` | View the profile | Yes |
| PUT | `/users/profile` | Update the name or password | Yes |

## Deployment

It was deployed on Railway during the course; that deployment is no longer running, so run it locally as shown above to try it. To deploy it on Railway again, every push to `main` redeploys. `railway.json` sets the Uvicorn start command and the `/health` check. The SQLite database lives on a volume mounted at `/data`.

| Variable | Production value |
|---|---|
| `ENVIRONMENT` | `production` |
| `SECRET_KEY` | a random key of at least 32 characters |
| `DATABASE_URL` | `sqlite:////data/auth.db` |
| `EMAIL_BACKEND` | `brevo_api` |
| `EMAIL_FROM` | a verified Brevo sender |
| `BREVO_API_KEY` | the Brevo API key |

Railway blocks SMTP ports on its free plans, so in production the email goes through Brevo's HTTPS API. Sending with `smtplib` is still in the code (`EMAIL_BACKEND=smtp`) and is used locally with Gmail.
