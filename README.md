# Sistema de Autenticación con OTP — FastAPI

API de autenticación con verificación en dos pasos: el usuario inicia sesión con correo y contraseña, recibe un **código OTP de 6 dígitos** por correo (válido 15 minutos) y, al verificarlo, obtiene un **token JWT** para acceder a las rutas protegidas.

**Stack:** FastAPI · SQLAlchemy 2 · SQLite · PyOTP · bcrypt · PyJWT · smtplib · pytest · Uvicorn

---

**Demo en vivo:** https://otp-auth-fastapi-production.up.railway.app

## Contenido

1. [Estructura del proyecto](#estructura-del-proyecto)
2. [Instalación local](#instalación-local)
3. [Variables de entorno](#variables-de-entorno)
4. [Uso de la API](#uso-de-la-api)
5. [Seguridad implementada](#seguridad-implementada)
6. [Tests](#tests)
7. [Despliegue en Railway](#despliegue-en-railway) · [Despliegue en Render](#despliegue-en-render)
8. [Organización por módulos](#organización-por-módulos)

---

## Estructura del proyecto

```
otp-auth-fastapi/
├── app/
│   ├── __init__.py
│   ├── main.py              # App FastAPI, manejo de errores, rutas /, /health
│   ├── config.py            # Variables de entorno (pydantic-settings)
│   ├── database.py          # Motor SQLAlchemy, sesión, Base, utcnow()
│   ├── models.py            # Tablas users, otp_codes, login_sessions
│   ├── schemas.py           # Esquemas Pydantic con validaciones y ejemplos
│   ├── security.py          # bcrypt y JWT
│   ├── middleware.py        # Middleware JWT + dependencias de usuario actual
│   ├── rate_limit.py        # Rate limiting por IP (ventana deslizante)
│   ├── static/
│   │   └── index.html       # Página web (HTML + JS, sin dependencias)
│   ├── routes/
│   │   ├── auth.py          # /auth/*
│   │   └── users.py         # /users/profile
│   └── services/
│       ├── email_service.py # Envío del OTP (smtplib / API Brevo / consola)
│       └── otp_service.py   # Generación y validación de OTP
├── tests/
│   ├── conftest.py          # Fixtures (BD en memoria, correo simulado)
│   ├── test_unit.py         # 14 tests unitarios
│   └── test_integration.py  # 15 tests de integración
├── .env.example
├── requirements.txt
├── railway.json             # Configuración de despliegue en Railway
├── render.yaml              # Configuración de despliegue en Render
├── .python-version          # Versión de Python para el hosting
└── pytest.ini
```

### Base de datos

| Tabla | Campos | Notas |
|---|---|---|
| `users` | id, email, password_hash, full_name, created_at, updated_at | `email` único, guardado en minúsculas |
| `otp_codes` | id, user_id, code, expires_at, used, created_at, **attempts** | `code` guarda el HMAC del código, no el código |
| `login_sessions` | id, user_id, token, expires_at, created_at, **revoked** | `token` guarda el SHA-256 del JWT |

Las columnas en negrita se agregaron a las pedidas en el enunciado: `attempts` para bloquear la fuerza bruta del OTP y `revoked` para cerrar sesiones sin borrar el historial.

---

## Instalación local

Requiere **Python 3.10 o superior**.

```bash
git clone https://github.com/<usuario>/otp-auth-fastapi.git
cd otp-auth-fastapi

python -m venv .venv
# Windows:      .venv\Scripts\activate
# Linux/macOS:  source .venv/bin/activate

pip install -r requirements.txt

cp .env.example .env        # en Windows: copy .env.example .env
# Edita .env y pon un SECRET_KEY propio:
python -c "import secrets; print(secrets.token_urlsafe(48))"

uvicorn app.main:app --reload
```

- **http://127.0.0.1:8000/** — página web para usar el sistema: crear cuenta, iniciar sesión, escribir el código, ver el perfil, renovar el token y cerrar sesión. Muestra en un panel cada petición a la API con su código HTTP y el contenido decodificado del JWT.
- **http://127.0.0.1:8000/docs** — documentación interactiva (Swagger).

Con `EMAIL_BACKEND=console` (valor por defecto del `.env.example`) el código OTP aparece en la terminal donde corre Uvicorn, así puedes probar sin configurar correo.

### Probar con Gmail en local

1. Activa la verificación en 2 pasos en tu cuenta de Google.
2. Crea una contraseña de aplicación en https://myaccount.google.com/apppasswords
3. En `.env`:
   ```
   EMAIL_BACKEND=smtp
   EMAIL_FROM=tu_correo@gmail.com
   SMTP_HOST=smtp.gmail.com
   SMTP_PORT=587
   SMTP_USER=tu_correo@gmail.com
   SMTP_PASSWORD=la contraseña de aplicación de 16 letras
   ```

---

## Variables de entorno

| Variable | Por defecto | Descripción |
|---|---|---|
| `SECRET_KEY` | — (obligatoria) | Llave para firmar JWT y OTP. Mínimo 32 caracteres |
| `ENVIRONMENT` | `development` | `development`, `production` o `test` |
| `DATABASE_URL` | `sqlite:///./auth.db` | Cadena de conexión SQLAlchemy |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `30` | Vida del JWT |
| `OTP_EXPIRE_MINUTES` | `15` | Vida del OTP (máximo 15) |
| `OTP_MAX_ATTEMPTS` | `5` | Intentos fallidos antes de anular el código |
| `OTP_RESEND_COOLDOWN_SECONDS` | `60` | Espera mínima entre códigos |
| `RATE_LIMIT_ENABLED` | `true` | Activa el rate limiting |
| `EMAIL_BACKEND` | `console` | `smtp`, `brevo_api` o `console` |
| `EMAIL_FROM`, `EMAIL_FROM_NAME` | — | Remitente de los correos |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_USE_SSL` | Gmail / 587 | Configuración SMTP |
| `BREVO_API_KEY` | — | Solo para `EMAIL_BACKEND=brevo_api` |

---

## Uso de la API

| Método | Ruta | Descripción | Auth | Rate limit |
|---|---|---|---|---|
| POST | `/auth/register` | Registrar usuario | No | 5/min |
| POST | `/auth/login` | Validar contraseña y enviar OTP | No | 5/min |
| POST | `/auth/verify-otp` | Verificar OTP y obtener JWT | No | 5/min |
| POST | `/auth/resend-otp` | Reenviar OTP | No | 3/min |
| POST | `/auth/refresh` | Nuevo JWT (revoca el actual) | Sí | — |
| POST | `/auth/logout` | Cerrar sesión y revocar token | Sí | — |
| GET | `/users/profile` | Ver perfil | Sí | — |
| PUT | `/users/profile` | Actualizar nombre y/o contraseña | Sí | — |

### Ejemplo completo con curl

```bash
URL=http://127.0.0.1:8000

# 1. Registro
curl -X POST $URL/auth/register -H "Content-Type: application/json" \
  -d '{"email":"erick@example.com","password":"Segura123","full_name":"Erick Donado"}'

# 2. Login -> llega el OTP al correo
curl -X POST $URL/auth/login -H "Content-Type: application/json" \
  -d '{"email":"erick@example.com","password":"Segura123"}'

# 3. Verificar OTP -> devuelve {"access_token": "...", "token_type": "bearer", "expires_in": 1800}
curl -X POST $URL/auth/verify-otp -H "Content-Type: application/json" \
  -d '{"email":"erick@example.com","code":"123456"}'

TOKEN=pega_aqui_el_access_token

# 4. Rutas protegidas
curl $URL/users/profile -H "Authorization: Bearer $TOKEN"
curl -X PUT $URL/users/profile -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"full_name":"Erick F. Donado"}'
curl -X POST $URL/auth/refresh -H "Authorization: Bearer $TOKEN"
curl -X POST $URL/auth/logout  -H "Authorization: Bearer $TOKEN"
```

En Swagger (`/docs`): después de `verify-otp`, copia el `access_token`, pulsa **Authorize** y pégalo.

### Códigos de respuesta

| Código | Cuándo |
|---|---|
| 200 / 201 | Operación exitosa / usuario creado |
| 400 | Datos de perfil inválidos o contraseña actual incorrecta |
| 401 | Credenciales, OTP o token inválidos, expirados o revocados |
| 409 | Correo ya registrado |
| 422 | Error de validación (formato de correo, contraseña débil, OTP no numérico…) |
| 429 | Rate limit superado o código pedido hace menos de 60 s (incluye `Retry-After`) |
| 503 | No se pudo enviar el correo |
| 500 | Error interno (mensaje genérico, el detalle solo queda en el log) |

---

## Seguridad implementada

**Contraseñas.** Se guardan con **bcrypt** (12 rondas, sal aleatoria por usuario). Se exige mínimo 8 caracteres con letras y números, y máximo 72 bytes porque bcrypt ignora lo que pase de ahí.

**OTP.**
- 6 dígitos generados con **PyOTP** a partir de un secreto aleatorio (`random_base32`, que usa el módulo `secrets`).
- Expira a los **15 minutos** (`expires_at`) y es de **un solo uso** (`used`).
- En la base de datos se guarda su **HMAC-SHA256** con `SECRET_KEY`: quien robe la base no puede leer los códigos.
- Se anula tras **5 intentos fallidos**, y generar uno nuevo invalida el anterior.
- El marcado como usado es atómico (`UPDATE … WHERE used = false`), así dos peticiones simultáneas con el mismo código no obtienen dos tokens.
- Espera de 60 s entre códigos y `resend-otp` solo funciona si hay un login pendiente: evita que se usen los endpoints para llenar de correos a alguien.

**JWT.** Firmado con HS256; incluye `sub`, `iat`, **`exp`** y `jti` (identificador único). Al decodificar se fija el algoritmo permitido, lo que bloquea el truco de `alg: none`.

**Sesiones y revocación.** Cada token emitido se registra en `login_sessions` (como hash SHA-256). Un token solo es válido si su firma es correcta, no expiró **y** su sesión no está revocada. `logout` y `refresh` marcan la sesión como revocada; cambiar la contraseña revoca todas las demás sesiones.

**Middleware.** `JWTAuthMiddleware` intercepta todas las peticiones a `/users/*`, `/auth/refresh` y `/auth/logout`, valida el header `Authorization: Bearer`, la firma y la expiración, y responde 401 antes de que la petición llegue a la ruta. La dependencia `get_current_session` completa la validación consultando la sesión en la base de datos.

**Rate limiting.** Ventana deslizante por IP y ruta en los endpoints públicos (ver tabla). Responde 429 con `Retry-After`.

**Sin fugas de información.**
- Correo inexistente y contraseña incorrecta dan la misma respuesta y tardan lo mismo (se compara contra un hash falso).
- `resend-otp` responde siempre igual.
- Los errores 422 no devuelven el valor enviado (FastAPI por defecto lo hace, y podría incluir la contraseña).
- Los errores 500 dan un mensaje genérico; los logs muestran el correo enmascarado (`e***@example.com`) y nunca el OTP ni el token.
- La app se niega a arrancar en producción con `EMAIL_BACKEND=console`.

---

## Tests

```bash
pytest
```

- `tests/test_unit.py` — **14 unitarios**: hashing, sal aleatoria, validación de contraseña, claims del JWT, JWT expirado, JWT con firma falsa, formato del OTP, OTP guardado como HMAC con 15 min, uso único, OTP expirado, límite de intentos, invalidación del anterior, rate limiter, rutas protegidas.
- `tests/test_integration.py` — **15 de integración**: flujo completo, correo duplicado, 422 sin eco de contraseña, login sin revelar usuarios, OTP incorrecto, reenvío, reenvío sin login previo, espera entre códigos, fallo de correo (503), rutas protegidas sin token, logout, refresh, actualización de perfil, página web y rate limiting.

Los tests usan una base SQLite **en memoria** y reemplazan el envío de correos por una lista (`outbox`), así no se necesita internet ni credenciales.

---

## Despliegue en Railway

Railway da un **trial de $5 por 30 días** y luego pasa al plan Free ($1 de crédito al mes). Para la entrega y la sustentación alcanza con el trial: **despliega pocos días antes** de presentar.

### ⚠️ Railway bloquea SMTP

En los planes Free, Trial y Hobby, Railway bloquea **todos** los puertos SMTP (25, 465, 587 y 2525). Ni Gmail ni Brevo por SMTP funcionan desde ahí, así que en Railway se usa el backend **`brevo_api`**, que envía por HTTPS. El código con `smtplib` sigue en el proyecto y es el que se usa en local con Gmail.

### Pasos

1. **Brevo:** crea una cuenta gratis en https://www.brevo.com, verifica tu correo como remitente (*Senders, Domains & Dedicated IPs → Senders*) y genera una API key (*SMTP & API → API Keys*).
2. **GitHub:** sube el proyecto a un repositorio (sin el `.env`).
3. **Railway:** entra a https://railway.com con tu cuenta de GitHub. Con la cuenta verificada obtienes el *Full Trial*.
4. **New Project → Deploy from GitHub repo** → elige el repositorio. Railway detecta Python, instala `requirements.txt` y usa el `startCommand` de `railway.json`.
5. **Volumen para SQLite**: en el lienzo del proyecto, clic derecho sobre el servicio → **Attach Volume** → *Mount path*: `/data`. Sin volumen, la base de datos se borra en cada deploy.
6. **Variables** (pestaña *Variables* del servicio → *Raw Editor*):
   ```
   ENVIRONMENT=production
   SECRET_KEY=<generada con: python -c "import secrets; print(secrets.token_urlsafe(48))">
   DATABASE_URL=sqlite:////data/auth.db
   EMAIL_BACKEND=brevo_api
   EMAIL_FROM=tu_correo_verificado_en_brevo@gmail.com
   EMAIL_FROM_NAME=OTP Auth API
   BREVO_API_KEY=xkeysib-...
   ```
   Fíjate en las **4 barras** de `sqlite:////data/auth.db`: es una ruta absoluta dentro del volumen.
7. **Dominio público:** *Settings → Networking → Generate Domain*.
8. **Verificar:** en *Deployments → View logs* deben aparecer `App iniciada (entorno=production, correo=brevo_api)` y `Uvicorn running on http://0.0.0.0:...`. **Toma captura** para la entrega. Luego abre `https://<tu-dominio>.up.railway.app/docs` y haz el flujo completo.

> Los correos enviados desde una dirección @gmail.com a través de Brevo pueden llegar a **spam**.

---

## Despliegue en Render

### ⚠️ Importante: Render free bloquea SMTP

Desde septiembre de 2025, los servicios **gratuitos** de Render bloquean las conexiones salientes a los puertos SMTP **25, 465 y 587**. Por eso **Gmail no funciona desde Render free** (sí funciona en local y en planes de pago). Railway hace lo mismo en sus planes Free y Hobby.

Opciones en Render free:

| Opción | `EMAIL_BACKEND` | Cómo |
|---|---|---|
| **A. Brevo SMTP puerto 2525** (recomendada, sigue usando smtplib) | `smtp` | `SMTP_HOST=smtp-relay.brevo.com`, `SMTP_PORT=2525`, usuario y *SMTP key* de Brevo |
| **B. API HTTPS de Brevo** (respaldo si 2525 también falla) | `brevo_api` | `BREVO_API_KEY` |
| C. Plan de pago de Render | `smtp` | Gmail tal cual (587) |

**Configurar Brevo (gratis, 300 correos/día):**
1. Crea una cuenta en https://www.brevo.com
2. *Senders, Domains & Dedicated IPs* → *Senders* → agrega y verifica tu correo (ese va en `EMAIL_FROM`).
3. Para la opción A: *SMTP & API* → pestaña *SMTP* → copia el **login** (`xxxx@smtp-brevo.com`) y genera una **SMTP key**.
4. Para la opción B: *SMTP & API* → pestaña *API Keys* → genera una API key.

> Los correos enviados desde una dirección @gmail.com por Brevo pueden llegar a **spam**. Revisa esa carpeta en la demo.

### Pasos

1. Sube el proyecto a GitHub (el `.env` **no** se sube).
2. En https://dashboard.render.com → **New → Blueprint** → elige el repositorio. Render lee `render.yaml`.
   *(Alternativa manual: New → Web Service, Build: `pip install -r requirements.txt`, Start: el `startCommand` de `render.yaml`.)*
3. En **Environment** completa las variables de correo de la opción elegida. Ejemplo opción A:
   ```
   EMAIL_BACKEND=smtp
   EMAIL_FROM=tu_correo_verificado@gmail.com
   SMTP_HOST=smtp-relay.brevo.com
   SMTP_PORT=2525
   SMTP_USER=xxxx@smtp-brevo.com
   SMTP_PASSWORD=tu_smtp_key
   ```
   `SECRET_KEY` la genera Render automáticamente.
4. Espera el deploy. En **Logs** debe aparecer `App iniciada (entorno=production, correo=smtp)` y `Uvicorn running on http://0.0.0.0:...`. **Toma captura de esos logs** (el parcial pide "logs de despliegue exitoso").
5. Abre `https://<tu-servicio>.onrender.com/docs` y prueba el flujo.

Si al hacer login responde **503**, revisa los logs: `TimeoutError` u `OSError` significa que el puerto está bloqueado → cambia a la opción B.

### Limitaciones del plan gratuito

- **SQLite se borra** en cada deploy o reinicio (el disco de Render free es efímero). Registra el usuario de prueba justo antes de la sustentación.
- El servicio **se duerme** tras ~15 min sin uso; la primera petición tarda ~1 minuto. Abre `/health` unos minutos antes de presentar.
- El rate limiter vive en memoria, por lo que se usa un solo proceso de Uvicorn. Con varios workers habría que moverlo a Redis.

---

## Organización por módulos

Para repartir la sustentación, el proyecto se divide en cinco bloques independientes:

| Módulo | Archivos | Qué debe saber explicar |
|---|---|---|
| 1. Base de datos | `config.py`, `database.py`, `models.py` | Tablas, relaciones, por qué se guardan hashes, `utcnow()` |
| 2. Seguridad | `security.py`, `middleware.py`, `rate_limit.py` | bcrypt, claims JWT, middleware vs. dependencia, revocación, 429 |
| 3. OTP y correo | `services/otp_service.py`, `services/email_service.py` | PyOTP, HMAC, expiración, intentos, smtplib/STARTTLS, bloqueo SMTP |
| 4. Endpoints | `routes/auth.py`, `routes/users.py`, `schemas.py`, `main.py` | Flujo de 2 pasos, validaciones, códigos HTTP, manejo de errores |
| 5. Calidad y despliegue | `tests/`, `README.md`, `railway.json`, `render.yaml`, `requirements.txt` | pytest, fixtures, mocks de correo, Railway/Render, variables de entorno |
