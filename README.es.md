# Autenticación en dos pasos con códigos OTP en FastAPI

[![tests](https://github.com/KanuSaru/otp-auth-fastapi/actions/workflows/tests.yml/badge.svg)](https://github.com/KanuSaru/otp-auth-fastapi/actions/workflows/tests.yml)

[English](README.md) · Español

**[Demo en vivo: otp.erickdonado.com](https://otp.erickdonado.com)** (corre en el plan gratuito de Render: la primera visita puede tardar hasta un minuto mientras despierta, y las cuentas se borran en cada reinicio)

Un backend en FastAPI para iniciar sesión con dos factores. El usuario escribe su correo y contraseña, recibe un **código de 6 dígitos por correo** (válido 15 minutos) y, al verificarlo, obtiene un **token JWT** para las rutas protegidas. Los tokens se pueden renovar y revocar, y el inicio de sesión nunca revela qué correos tienen cuenta.

Incluye una página web que recorre todo el flujo y muestra cada petición a la API y su respuesta en el momento, así se ve lo que hace el backend sin abrir Swagger.

![Crear una cuenta, escribir el código recibido por correo y entrar a la sesión, mientras el registro de peticiones a la API se llena a la derecha](docs/demo.gif)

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

El `.env` opcional (`env_file` con `required: false`) requiere Docker Compose 2.24 o superior; compruébalo con `docker compose version`.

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
- **Límites de peticiones** por IP y ruta en registro, login, verificación y reenvío del OTP, más 60 segundos de espera entre códigos. Detrás de un proxy, la IP del cliente se lee de `X-Forwarded-For` contando `TRUSTED_PROXY_HOPS` entradas desde la derecha, así que un cliente no puede saltarse el límite falsificando las primeras entradas del encabezado (ver [Despliegue](#despliegue)).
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
pip install -r requirements-dev.txt   # las dependencias de la app más pytest
pytest
```

36 pruebas: 17 unitarias y 19 de integración. Usan una base en memoria y no envían correos reales.

Además hay 3 pruebas de navegador que manejan la página web en Chromium con [Playwright](https://playwright.dev/python/): registro, errores en los campos, un código equivocado, volver a iniciar sesión durante la espera, la sesión, renovar el token y el vencimiento de la sesión. Arrancan la app por su cuenta y leen el código de su salida:

```bash
pip install -r requirements-e2e.txt
playwright install chromium
pytest -m e2e
```

Si alguna falla, se guardan una captura y el log del servidor en `e2e-artifacts/`.

GitHub Actions corre las pruebas en cada push con Python 3.10, 3.12 y 3.13, corre las pruebas de navegador y construye la imagen de Docker para comprobar que la app arranca.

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

Estuvo desplegado en Railway durante el curso; ese despliegue ya no está activo. Para volver a desplegarlo sirve cualquier servicio que corra una imagen de Docker.

**Render, con un clic:** el botón de abajo lee [`render.yaml`](render.yaml), crea un servicio web gratuito a partir del Dockerfile y genera el `SECRET_KEY`. Pide `EMAIL_FROM` y `BREVO_API_KEY` (sirve una cuenta gratuita de [Brevo](https://www.brevo.com/)). El plan gratuito no tiene disco persistente, así que la base de datos empieza vacía tras cada reinicio o despliegue: suficiente para una demo.

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/KanuSaru/otp-auth-fastapi)

**Cualquier otro servicio:** monta un volumen en `/data` para la base SQLite y define estas variables:

| Variable | Valor en producción |
|---|---|
| `ENVIRONMENT` | `production` |
| `SECRET_KEY` | clave aleatoria de al menos 32 caracteres |
| `DATABASE_URL` | `sqlite:////data/auth.db` (el valor por defecto de la imagen) |
| `EMAIL_BACKEND` | `brevo_api` |
| `EMAIL_FROM` | remitente verificado en Brevo |
| `BREVO_API_KEY` | clave de la API de Brevo |
| `TRUSTED_PROXY_HOPS` | `1` detrás de un proxy que añade entradas a `X-Forwarded-For` (Render, Railway); `0` si los clientes se conectan directamente a la app. Sin definir, vale `1` con `ENVIRONMENT=production` y `0` en los demás casos (local, `docker compose`) |
| `FORWARDED_ALLOW_IPS` | opcional, lo lee Uvicorn: las IP del proxy del servicio (o `*` si solo el proxy llega a la app), para que confíe en el `X-Forwarded-Proto` del proxy. El límite de peticiones no depende de ella |

En Railway, cada push a `main` despliega de nuevo; `railway.json` define el chequeo en `/health` y la política de reinicio, y el comando del Dockerfile arranca la app en el `$PORT` de Railway. Define las variables de arriba en la configuración del servicio, incluidas `TRUSTED_PROXY_HOPS=1` (también el valor por defecto en producción) y, si quieres, `FORWARDED_ALLOW_IPS=*`. Railway bloquea los puertos SMTP en sus planes gratuitos, por eso en producción el correo se envía por la API HTTPS de Brevo. El envío con `smtplib` sigue en el código (`EMAIL_BACKEND=smtp`) y se usa en local con Gmail.

## Acerca del proyecto

| | |
|---|---|
| Autor | Erick Fabián Donado Fonseca |
| Asignatura | Desarrollo de Software, parcial |
| Docente | Rafael Bladimir Pérez Meriño |
| Universidad | Universidad Simón Bolívar, Barranquilla |

**Informe técnico completo:** [`docs/Informe-Parcial-OTP-FastAPI.pdf`](docs/Informe-Parcial-OTP-FastAPI.pdf). Explica la arquitectura, el modelo de datos, la implementación, las medidas de seguridad, las pruebas, el despliegue y las evidencias de funcionamiento. Después de la entrega, el código, la interfaz web y los mensajes de la API pasaron al inglés, y luego se mejoraron la interfaz y se agregó Docker; el informe conserva las capturas de la versión anterior en español.
