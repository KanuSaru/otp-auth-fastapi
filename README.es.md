# Sistema de Autenticación con OTP — FastAPI

[![tests](https://github.com/KanuSaru/otp-auth-fastapi/actions/workflows/tests.yml/badge.svg)](https://github.com/KanuSaru/otp-auth-fastapi/actions/workflows/tests.yml)

[English](README.md) · Español

Un backend en FastAPI para iniciar sesión con dos factores. El usuario escribe su correo y contraseña, recibe un **código de 6 dígitos por correo** (válido 15 minutos) y, al verificarlo, obtiene un **token JWT** para las rutas protegidas. Los tokens se pueden renovar y revocar, y el inicio de sesión nunca revela qué correos tienen cuenta.

Incluye una página web que recorre todo el flujo y muestra cada petición a la API y su respuesta en el momento, así se ve lo que hace el backend sin abrir Swagger.

**Stack:** FastAPI · SQLAlchemy · SQLite · PyOTP · bcrypt · PyJWT · smtplib / Brevo · pytest · Docker

## Pruébalo con un solo comando

Con [Docker](https://docs.docker.com/get-docker/):

```bash
git clone https://github.com/KanuSaru/otp-auth-fastapi.git
cd otp-auth-fastapi
docker compose up
```

Abre http://localhost:8000. En este modo no se envía ningún correo: el código aparece en la terminal donde corre `docker compose`, y la página lo indica. La documentación interactiva de la API está en http://localhost:8000/docs.

El archivo de compose trae un `SECRET_KEY` de relleno para que arranque sin configurar nada. Sirve para probar el proyecto en local, y la app se niega a arrancar con él en producción. Para usar tu propia configuración (una clave real, Gmail o Brevo), copia `.env.example` a `.env` y edítalo: compose lo lee automáticamente.

## Cómo funciona el inicio de sesión

```mermaid
sequenceDiagram
    actor U as Usuario
    participant A as API
    participant M as Correo

    U->>A: POST /auth/login (correo + contraseña)
    A->>A: Verifica la contraseña con bcrypt
    A->>M: Código de 6 dígitos (se guarda solo su HMAC)
    A-->>U: 200 "Código enviado" + expires_in, resend_after
    M-->>U: Llega el código
    U->>A: POST /auth/verify-otp (correo + código)
    A->>A: Revisa vencimiento, intentos y uso único
    A-->>U: JWT (su hash se guarda como sesión)
    U->>A: GET /users/profile (Bearer JWT)
    A-->>U: Perfil
    U->>A: POST /auth/refresh o /auth/logout
    A->>A: Revoca el token actual
```

## Seguridad

- **Contraseñas** con hash bcrypt. Las que superan el límite de 72 bytes de bcrypt se rechazan en lugar de recortarse en silencio.
- **Códigos OTP** guardados como un HMAC con `SECRET_KEY`, nunca en texto plano. Cada uno sirve una vez, vence a los 15 minutos y se anula tras 5 intentos fallidos; un código nuevo anula el anterior.
- **El inicio de sesión no revela cuentas:** un correo desconocido y una contraseña incorrecta reciben la misma respuesta y tardan lo mismo, y pedir un reenvío responde igual exista o no la cuenta. (El registro sí indica si un correo ya está en uso.)
- **Sesiones:** se guarda el SHA-256 de cada JWT, así que el logout y el refresh revocan el token antes de que venza. Cambiar la contraseña cierra las demás sesiones.
- **Límites de peticiones** por IP y ruta en registro, login, verificación y reenvío del OTP, más 60 segundos de espera entre códigos.
- **Los errores de validación** nunca devuelven los valores enviados, y los errores inesperados responden un 500 genérico.

## Ejecutar sin Docker

Requiere Python 3.10 o superior.

```bash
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

```bash
uvicorn app.main:app --reload
```

- http://127.0.0.1:8000: interfaz web (registro, login, código y perfil)
- http://127.0.0.1:8000/docs: documentación interactiva (Swagger)

## Pruebas

```bash
pytest
```

31 pruebas: 15 unitarias y 16 de integración. Usan una base en memoria y no envían correos reales. GitHub Actions las corre en cada push con Python 3.10, 3.12 y 3.13, y además construye la imagen de Docker y comprueba que la app arranca.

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
| GET | `/info` | Versión de la API y tiempos del OTP | No |
| GET | `/health` | Chequeo de salud | No |

`/auth/login` y `/auth/resend-otp` devuelven `expires_in` y `resend_after` (en segundos) junto con el mensaje. Si se envió un código hace menos de un minuto, `/auth/login` responde 429 con `Retry-After` y `X-OTP-Pending: true`: el código anterior sigue sirviendo, así que un cliente puede pasar directo al paso del código.

## Despliegue

Estuvo desplegado en Railway durante el curso; ese despliegue ya no está activo. Para volver a desplegarlo sirve cualquier servicio que corra una imagen de Docker (Railway, Render, Fly.io…). Monta un volumen en `/data` para la base SQLite y define estas variables:

| Variable | Valor en producción |
|---|---|
| `ENVIRONMENT` | `production` |
| `SECRET_KEY` | clave aleatoria de al menos 32 caracteres |
| `DATABASE_URL` | `sqlite:////data/auth.db` (el valor por defecto de la imagen) |
| `EMAIL_BACKEND` | `brevo_api` |
| `EMAIL_FROM` | remitente verificado en Brevo |
| `BREVO_API_KEY` | clave de la API de Brevo |
| `FORWARDED_ALLOW_IPS` | las IP del proxy del servicio (o `*` si solo el proxy llega a la app), para que el límite de peticiones vea la IP real del cliente |

En Railway, cada push a `main` despliega de nuevo; `railway.json` define el comando de arranque y el chequeo en `/health`. Railway bloquea los puertos SMTP en sus planes gratuitos, por eso en producción el correo se envía por la API HTTPS de Brevo. El envío con `smtplib` sigue en el código (`EMAIL_BACKEND=smtp`) y se usa en local con Gmail.

## Acerca del proyecto

| | |
|---|---|
| Autor | Erick Fabián Donado Fonseca |
| Asignatura | Desarrollo de Software — Parcial |
| Docente | Rafael Bladimir Pérez Meriño |
| Universidad | Universidad Simón Bolívar, Barranquilla |

**Informe técnico completo:** [`docs/Informe-Parcial-OTP-FastAPI.pdf`](docs/Informe-Parcial-OTP-FastAPI.pdf). Explica la arquitectura, el modelo de datos, la implementación, las medidas de seguridad, las pruebas, el despliegue y las evidencias de funcionamiento. Después de la entrega, el código, la interfaz web y los mensajes de la API pasaron al inglés, y luego se mejoraron la interfaz y se agregó Docker; el informe conserva las capturas de la versión anterior en español.
