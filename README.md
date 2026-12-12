# Two-step authentication with OTP codes in FastAPI

[![tests](https://github.com/KanuSaru/otp-auth-fastapi/actions/workflows/tests.yml/badge.svg)](https://github.com/KanuSaru/otp-auth-fastapi/actions/workflows/tests.yml)

English · [Español](README.es.md)

**[Live demo: otp.erickdonado.com](https://otp.erickdonado.com)** (it runs on Render's free plan: the first visit can take up to a minute while it wakes up, and accounts are cleared on each restart)

A FastAPI backend for sign-in with two factors. The user enters an email and password, receives a **6-digit code by email** (valid for 15 minutes) and, once it's verified, gets a **JWT** for the protected routes. Tokens can be renewed and revoked, and sign-in never reveals which emails have an account.

It comes with a web page that walks through the whole flow and shows every API request and response as it happens, so you can see what the backend does without opening Swagger.

![Creating an account, entering the emailed code and landing in the session, with the API request log filling in on the right](docs/demo.gif)

**Stack:** FastAPI · SQLAlchemy · SQLite · PyOTP · bcrypt · PyJWT · smtplib / Brevo · pytest · Docker

## Try it in one command

With [Docker](https://docs.docker.com/get-docker/):

```bash
git clone https://github.com/KanuSaru/otp-auth-fastapi.git
cd otp-auth-fastapi
docker compose up
```

Open http://localhost:8000. No email is sent in this mode: the code is printed in the terminal running `docker compose`, and the page tells you so. The interactive API docs are at http://localhost:8000/docs.

The compose file uses a placeholder `SECRET_KEY` so it starts without any setup. It's fine for trying the project locally, and the app refuses to start with it in production. To use your own settings (a real key, Gmail or Brevo), copy `.env.example` to `.env` and edit it: compose reads it automatically.

The optional `.env` (`env_file` with `required: false`) needs Docker Compose 2.24 or later; check with `docker compose version`.

## How sign-in works

```mermaid
sequenceDiagram
    actor U as User
    participant A as API
    participant M as Email

    U->>A: POST /auth/login (email + password)
    A->>A: Check the password with bcrypt
    A->>M: 6-digit code (stored only as an HMAC)
    A-->>U: 200 "Code sent" + expires_in, resend_after
    M-->>U: The code arrives
    U->>A: POST /auth/verify-otp (email + code)
    A->>A: Check expiry, attempts, single use
    A-->>U: JWT (its hash is saved as a session)
    U->>A: GET /users/profile (Bearer JWT)
    A-->>U: Profile
    U->>A: POST /auth/refresh or /auth/logout
    A->>A: Revoke the current token
```

## Security

- **Passwords** are hashed with bcrypt. Ones longer than bcrypt's 72-byte limit are rejected rather than silently cut.
- **OTP codes** are stored as an HMAC keyed with `SECRET_KEY`, never in plain text. Each works once, expires after 15 minutes, and is cancelled after 5 wrong tries; a new code invalidates the previous one.
- **Sign-in doesn't reveal accounts:** an unknown email and a wrong password get the same answer and take the same time, and a resend request gets the same answer whether or not the email has an account. (Registration does say when an email is already taken.)
- **Sessions** store a SHA-256 of each JWT, so logout and refresh truly revoke a token before it expires. Changing the password closes the user's other sessions.
- **Rate limits** per IP and route on sign-up, sign-in, OTP checks and resends, plus a 60-second wait between codes. Behind a proxy, the client IP is read from `X-Forwarded-For` counting `TRUSTED_PROXY_HOPS` entries from the right, so a client can't dodge the limit by forging the header's leading entries (see [Deployment](#deployment)).
- **Validation errors** never echo the submitted values, and unexpected errors return a generic 500.

## Run it without Docker

Needs Python 3.10 or later.

```bash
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
pip install -r requirements-dev.txt   # the app's dependencies plus pytest
pytest
```

36 tests: 17 unit and 19 integration. They use an in-memory database and send no real email.

There are also 3 browser tests that drive the web page in Chromium with [Playwright](https://playwright.dev/python/): sign-up, field errors, a wrong code, signing in again within the cooldown, the session, renewing the token and session expiry. They start the app on their own and read the code from its output:

```bash
pip install -r requirements-e2e.txt
playwright install chromium
pytest -m e2e
```

If one fails, a screenshot and the server log are saved in `e2e-artifacts/`.

GitHub Actions runs the tests on every push with Python 3.10, 3.12 and 3.13, runs the browser tests, and builds the Docker image to check that the app starts.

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
| GET | `/info` | API version and OTP timings | No |
| GET | `/health` | Health check | No |

`/auth/login` and `/auth/resend-otp` return `expires_in` and `resend_after` (in seconds) with the message. If a code was sent less than a minute earlier, `/auth/login` answers 429 with `Retry-After` and `X-OTP-Pending: true`: the earlier code still works, so a client can go straight to the code step.

## Deployment

It was deployed on Railway during the course; that deployment is no longer running. To deploy it again, any host that runs a Docker image works.

**Render, in one click:** the button below reads [`render.yaml`](render.yaml), creates a free web service from the Dockerfile and generates `SECRET_KEY`. It asks for `EMAIL_FROM` and `BREVO_API_KEY` (a free [Brevo](https://www.brevo.com/) account works). The free plan has no persistent disk, so the database starts empty after each restart or deploy: fine for a demo.

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/KanuSaru/otp-auth-fastapi)

**Any other host:** mount a volume at `/data` for the SQLite database, and set these variables:

| Variable | Production value |
|---|---|
| `ENVIRONMENT` | `production` |
| `SECRET_KEY` | a random key of at least 32 characters |
| `DATABASE_URL` | `sqlite:////data/auth.db` (the image's default) |
| `EMAIL_BACKEND` | `brevo_api` |
| `EMAIL_FROM` | a verified Brevo sender |
| `BREVO_API_KEY` | the Brevo API key |
| `TRUSTED_PROXY_HOPS` | `1` behind one proxy that appends to `X-Forwarded-For` (Render, Railway); `0` if clients connect to the app directly. Unset, it is `1` when `ENVIRONMENT=production` and `0` otherwise (local runs, `docker compose`) |
| `FORWARDED_ALLOW_IPS` | optional, read by Uvicorn: the host's proxy IPs (or `*` if only the proxy can reach the app), so it trusts the proxy's `X-Forwarded-Proto`. The rate limit doesn't depend on it |

On Railway, every push to `main` redeploys; `railway.json` sets the `/health` check and the restart policy, and the Dockerfile's command starts the app on Railway's `$PORT`. Set the variables above in the service's settings, including `TRUSTED_PROXY_HOPS=1` (also the default in production) and, optionally, `FORWARDED_ALLOW_IPS=*`. Railway blocks SMTP ports on its free plans, so in production the email goes through Brevo's HTTPS API. Sending with `smtplib` is still in the code (`EMAIL_BACKEND=smtp`) and is used locally with Gmail.

## About

| | |
|---|---|
| Author | Erick Fabián Donado Fonseca |
| Course | Software Development, midterm project |
| Instructor | Rafael Bladimir Pérez Meriño |
| University | Universidad Simón Bolívar, Barranquilla |

**Full technical report (in Spanish):** [`docs/Informe-Parcial-OTP-FastAPI.pdf`](docs/Informe-Parcial-OTP-FastAPI.pdf). It covers the architecture, data model, implementation, security measures, tests, deployment and evidence that it works. It was submitted in Spanish; the code, web page and API messages were switched to English afterwards, and the web page and Docker setup were improved later, so its screenshots show the earlier Spanish version.
