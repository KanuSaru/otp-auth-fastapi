# Sistema de Autenticación con OTP — FastAPI

[![pruebas](https://github.com/KanuSaru/otp-auth-fastapi/actions/workflows/pruebas.yml/badge.svg)](https://github.com/KanuSaru/otp-auth-fastapi/actions/workflows/pruebas.yml)

Autenticación en dos pasos: el usuario inicia sesión con correo y contraseña, recibe un **código OTP de 6 dígitos** por correo (válido 15 minutos) y, al verificarlo, obtiene un **token JWT** para las rutas protegidas.

**Demo en vivo:** https://otp-auth-fastapi-production.up.railway.app
**Documentación de la API:** https://otp-auth-fastapi-production.up.railway.app/docs
**Informe técnico completo:** [`docs/Informe-Parcial-OTP-FastAPI.pdf`](docs/Informe-Parcial-OTP-FastAPI.pdf)

| | |
|---|---|
| Autor | Erick Fabián Donado Fonseca |
| Asignatura | Desarrollo de Software — Parcial |
| Docente | Rafael Bladimir Pérez Meriño |
| Universidad | Universidad Simón Bolívar, Barranquilla |

**Stack:** FastAPI · SQLAlchemy · SQLite · PyOTP · bcrypt · PyJWT · smtplib / Brevo · pytest · Uvicorn · Railway

El informe explica la arquitectura, el modelo de datos, la implementación, las medidas de seguridad, las pruebas, el despliegue y las evidencias de funcionamiento.

---

## Instalación local

Requiere Python 3.10 o superior.

```bash
git clone https://github.com/KanuSaru/otp-auth-fastapi.git
cd otp-auth-fastapi

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env               # Windows: copy .env.example .env
```

En `.env`, escribe un `SECRET_KEY` propio:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Con `EMAIL_BACKEND=console`, el código OTP aparece en la terminal, así puedes probar sin configurar el correo. Las opciones de Gmail y Brevo están explicadas en `.env.example`.

## Ejecutar

```bash
uvicorn app.main:app --reload
```

- http://127.0.0.1:8000: interfaz web (registro, login, código y perfil)
- http://127.0.0.1:8000/docs: documentación interactiva (Swagger)

## Pruebas

```bash
pytest
```

29 pruebas: 14 unitarias y 15 de integración. Usan una base en memoria y no envían correos reales. GitHub Actions las corre en cada push con Python 3.10, 3.12 y 3.13.

## Endpoints

| Método | Ruta | Descripción | Auth |
|---|---|---|---|
| POST | `/auth/register` | Registrar usuario | No |
| POST | `/auth/login` | Validar contraseña y enviar OTP | No |
| POST | `/auth/verify-otp` | Verificar OTP y obtener JWT | No |
| POST | `/auth/resend-otp` | Reenviar OTP | No |
| POST | `/auth/refresh` | Renovar el JWT (revoca el actual) | Sí |
| POST | `/auth/logout` | Cerrar sesión y revocar el token | Sí |
| GET | `/users/profile` | Ver perfil | Sí |
| PUT | `/users/profile` | Actualizar nombre o contraseña | Sí |

## Despliegue

Desplegado en Railway desde este repositorio; cada push a `main` despliega de nuevo. `railway.json` define el arranque con Uvicorn y el chequeo de salud en `/health`. La base SQLite vive en un volumen montado en `/data`.

| Variable | Valor en producción |
|---|---|
| `ENVIRONMENT` | `production` |
| `SECRET_KEY` | clave aleatoria de al menos 32 caracteres |
| `DATABASE_URL` | `sqlite:////data/auth.db` |
| `EMAIL_BACKEND` | `brevo_api` |
| `EMAIL_FROM` | remitente verificado en Brevo |
| `BREVO_API_KEY` | clave de la API de Brevo |

Railway bloquea los puertos SMTP en sus planes gratuitos, por eso en producción el correo se envía por la API HTTPS de Brevo. El envío con `smtplib` sigue en el código (`EMAIL_BACKEND=smtp`) y se usa en local con Gmail.
