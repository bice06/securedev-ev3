# Punto 1 – Implementación de Pipeline e Identificación y Corrección de Vulnerabilidades

**Asignatura:** OCY1102 – Ciberseguridad en Desarrollo (Evaluación Parcial N°3)  
**Directorio de trabajo:** `02_Trabajo/`  
**Fecha de ejecución:** 28/11/2026

---

## 1. Preparación y respaldo del código original

1. Se inspeccionó la carpeta `__MACOSX/` extraída del `.zip` y se verificó mediante encabezado binario (`00 05 16 07 ... "Mac OS X"`) que `._app.py`, `._archivo.html` y `._init_db.py` correspondían únicamente a metadatos AppleDouble de macOS (sin código fuente), por lo que se eliminó `__MACOSX/`.
2. Se respaldó intacto el código original entregado por el docente en `vulnerable/`:
   - `vulnerable/app.py`
   - `vulnerable/init_db.py`
   - `vulnerable/archivo.html`
   - `vulnerable/README.txt`

Esto permite ejecutar y evidenciar el escenario **antes (`VERSION=vulnerable`)** y **después (`VERSION=segura`)** desde el mismo repositorio.

---

## 2. Vulnerabilidades identificadas y correcciones aplicadas

Se revisó el código original (`vulnerable/app.py`, `vulnerable/init_db.py`, `vulnerable/archivo.html`, `vulnerable/README.txt`) y se implementaron las versiones corregidas en `app.py` e `init_db.py`:

| ID | Vulnerabilidad | Ubicación original | OWASP / CWE | Severidad | Mitigación aplicada |
|---|---|---|---|---|---|
| V1 | SQL Injection | `app.py` L26, L54, L77 (`f-strings`) | A03 / CWE-89 | Crítica | Consultas parametrizadas con `?`, validación regex de `username` y registro `sqli_attempt`. |
| V2 | XSS almacenado | `app.py` L57–69 (`render_template_string` con f-string) | A03 / CWE-79 | Alta | Plantillas Jinja2 estáticas con autoescape `{{ }}` + cabecera `Content-Security-Policy` + registro `xss_attempt`. |
| V3 | CSRF en `/update_bio` | `app.py` L63–78 (sin token) | A01 / CWE-352 | Alta | Token CSRF aleatorio por sesión validado con `hmac.compare_digest` (HTTP 403 si falla) + cookie `SameSite=Lax`. |
| V4 | Cookie de sesión en texto plano | `app.py` L33 (`user_session=<username>`) | A07 / CWE-565 | Crítica | Sesión firmada de Flask (`APP_SECRET_KEY`), `HttpOnly`, `SameSite=Lax`, expiración de 30 min y `session.clear()` en login. |
| V5 | Contraseñas en texto plano | `init_db.py` L20–21 | A02 / CWE-256 | Alta | Hash `scrypt` mediante `generate_password_hash` y verificación con `check_password_hash`. |
| V6 | Credenciales fijas débiles | `init_db.py` L20–21 (`admin123`, `12345`) | A07 / CWE-798 | Alta | Contraseñas inyectadas por variables de entorno (`APP_ADMIN_PASSWORD`, `APP_ALUMNO_PASSWORD`) desde Jenkins Credentials. |
| V7 | Modo debug activo | `app.py` L92 (`debug=True`) | A05 / CWE-489 | Crítica | `debug=False`, ejecución en contenedor con `gunicorn` y páginas genéricas para errores 404/500. |
| V8 | Falta de cabeceras de seguridad | Todas las respuestas | A05 / CWE-693 | Media | `CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `COOP/CORP/COEP`, `Cache-Control: no-store` y cabecera `Server: SecureDev`. |
| V9 | Sin protección contra fuerza bruta | `app.py` `/login` | A07 / CWE-307 | Media | Límite de 5 intentos fallidos por IP en ventana de 5 minutos; bloquea con HTTP 429 (`brute_force_blocked`). |
| V10 | Sin registro ni monitorización | Toda la aplicación | A09 / CWE-778 | Media | Logs estructurados `SECURITY_EVENT` y endpoint `/metrics` para Prometheus (`login_failed_total`, `login_success_total`, `security_events_total`, `http_requests_total`, `http_request_duration_seconds`). |
| V11 | Dependencias sin versión fijada | `README.txt` (`pip install flask`) | A06 / CWE-1104 | Media | Archivos separados con versiones fijadas: `requirements-vulnerable.txt`, `requirements-segura.txt` y `requirements-dev.txt`. |

---

## 3. Archivos creados en `02_Trabajo/`

| Archivo | Propósito |
|---|---|
| `app.py` | Aplicación Flask endurecida (V1–V10), endpoint `/health` y `/metrics`. |
| `init_db.py` | Inicialización de SQLite con hashes `scrypt` y contraseñas desde variables de entorno. |
| `requirements-vulnerable.txt` | Dependencias antiguas (`Flask==2.0.1`, `Werkzeug==2.0.1`, `Jinja2==3.0.1`) para evidencia "antes". |
| `requirements-segura.txt` | Dependencias fijadas y auditadas para producción (`Flask==3.1.3`, `Werkzeug==3.1.9`, `Jinja2==3.1.6`, `gunicorn==25.1.0`, `prometheus-client==0.24.1`, etc.). |
| `requirements-dev.txt` | Herramientas de análisis y pruebas (`pytest==9.0.2`, `bandit==1.9.3`, `pip-audit==2.10.0`), excluidas de producción. |
| `tests/test_security.py` | 8 pruebas automatizadas de seguridad (`pytest`). |
| `Dockerfile` | Multi-etapa con targets `vulnerable` (`python:3.9-slim`), `segura` (`python:3.12-slim`, usuario no root `uid 10001`, `gunicorn`, `HEALTHCHECK`) y `test`. |
| `jenkins/Dockerfile` | Imagen `jenkins/jenkins:lts` con cliente `docker.io` instalado para construir y desplegar contenedores. |
| `docker-compose.yml` | Levanta el contenedor `jenkins` en la red `devsecops` (puerto `8080`, socket Docker montado). |
| `Jenkinsfile` | Pipeline CI/CD parametrizado (`VERSION`: `segura` / `vulnerable`) con 7 etapas: Checkout, Build, SAST (Bandit), SCA (`pip-audit`), Pruebas (`pytest`), Deploy y Reportes/Trazabilidad. |
| `.gitignore` / `.gitattributes` | Exclusión de archivos locales (`.db`, `__pycache__`, `reportes/`) y saltos de línea LF para scripts y Docker/Jenkins. |

---

## 4. Verificaciones reales ejecutadas en Docker

Se construyeron las 3 imágenes (`test`, `segura` y `vulnerable`) y se ejecutaron los controles de seguridad del pipeline en local:

### 4.1 SAST – Bandit
- **Código original (`vulnerable/app.py`, `vulnerable/init_db.py`):**
  - **4 hallazgos:** 1 severidad **High** (`B201: flask_debug_true` en línea 92) y 3 severidad **Medium** (`B608: hardcoded_sql_expressions` en líneas 26, 54 y 77).
- **Código corregido (`app.py`, `init_db.py`):**
  - **`No issues identified.`** (0 High, 0 Medium, 0 Low — exit code `0`).

### 4.2 SCA – `pip-audit`
- **`requirements-vulnerable.txt`:**
  - **`Found 34 known vulnerabilities in 3 packages`** (`flask 2.0.1`, `werkzeug 2.0.1`, `jinja2 3.0.1`).
- **`requirements-segura.txt`:**
  - En la primera corrida `pip-audit` detectó 1 vulnerabilidad (`PYSEC-2026-4312` en `Werkzeug 3.1.6`, corregida en `3.1.9`).
  - Se actualizó `Werkzeug==3.1.9` y se re-ejecutó: **`No known vulnerabilities found`** (exit code `0`).

### 4.3 Pruebas automatizadas de seguridad – `pytest`
Se ejecutó `pytest -v tests/test_security.py` dentro del contenedor `securedev-test:local` (tras fijar `ENV PYTHONPATH=/app` en la etapa `test` del `Dockerfile`):
- **Resultado:** **`8 passed in 1.87s`** (exit code `0`):
  1. `test_sqli_login_bloqueado` — PASSED
  2. `test_xss_almacenado_escapado` — PASSED
  3. `test_csrf_sin_token_bloqueado` — PASSED
  4. `test_cookie_sesion_segura` — PASSED
  5. `test_fuerza_bruta_bloqueada_429` — PASSED
  6. `test_passwords_hasheadas_en_bd` — PASSED
  7. `test_cabeceras_seguridad` — PASSED
  8. `test_endpoint_metricas_prometheus` — PASSED

### 4.4 Prueba de arranque del contenedor de producción (`segura`)
Se levantó temporalmente `securedev-app:segura-local` en el puerto `5000` (usuario `uid 10001`, `gunicorn`) y se comprobó:
- `GET /health` → `{"status":"ok"}` (HTTP 200)
- `GET /login` → HTTP 200
- `GET /metrics` → expone `http_requests_total` y métricas de seguridad (HTTP 200)
- Contenedor temporal eliminado tras la prueba.

### 4.5 Pruebas funcionales de explotación (antes vs después)

Se levantó primero el contenedor `securedev-app:vulnerable-local` y luego `securedev-app:segura-local` en `http://127.0.0.1:5000`, ejecutando las mismas 7 comprobaciones HTTP sobre ambos:

| Prueba | Acción / payload | Resultado en `vulnerable` | Resultado en `segura` |
|---|---|---|---|
| SQLi en `/login` | `username="admin' OR '1'='1"`, `password="x"` | HTTP `302` → `/dashboard` (acceso sin contraseña) | HTTP `401` (bloqueado, `Location=None`) |
| Cookie de sesión | Login válido como `admin` | `Set-Cookie: user_session=admin; Path=/` (texto plano, sin flags) | `Set-Cookie: session=.eJyr...; HttpOnly; SameSite=Lax` (firmada) |
| Manipulación de cookie | `GET /dashboard` con `Cookie: user_session=admin` | HTTP `200`, muestra `Panel de admin` | HTTP `302` → `/login` (rechazada) |
| CSRF en `/update_bio` | `POST /update_bio` con sesión válida y sin `csrf_token` | HTTP `302` → `/dashboard` (biografía modificada) | HTTP `403` (rechazado por falta de token) |
| XSS almacenado | Biografía `<img src=x onerror=alert(1)>` | Se renderiza sin escapar (`raw_unescaped=True`) | Se escapa como `&lt;img ...&gt;` (`raw_unescaped=False`) |
| Fuerza bruta | 7 intentos fallidos seguidos contra `admin` | `[401, 401, 401, 401, 401, 401, 401]` (sin límite) | `[401, 401, 401, 401, 401, 429, 429]` (bloqueo desde el 6°) |
| Debug / manejo de errores | Comilla simple en `vulnerable` / ruta inexistente en `segura` | HTTP `500` con traceback de Werkzeug expuesto | HTTP `404` genérico sin información interna (`werkzeug_exposed=False`) |

### 4.6 Control de versiones local (Git)

Se inicializó el repositorio Git en `02_Trabajo/` (rama `main`, autor `Benjamín Campos`) con commits trazables:
- `c6ad4db` — `chore: agrega codigo original vulnerable del docente`
- `283bdbc` — `fix: corrige SQLi, XSS, CSRF, sesion, passwords y debug`
- `f731f47` — `ci: agrega Dockerfile multi-etapa, Docker Compose y pipeline Jenkins con OWASP ZAP`

---

## 5. Pendiente para ejecutar el pipeline desde Jenkins (cuando tú indiques)

1. Conectar el repositorio local a GitHub (`git remote add origin ...` y `git push -u origin main`).
2. Levantar Jenkins con `docker compose up -d --build`.
3. Configurar en Jenkins las credenciales (`app-secret-key`, `app-admin-password`, `app-alumno-password`) y el job *Pipeline script from SCM* apuntando al repositorio.
4. Ejecutar Build A (`VERSION=vulnerable`) y Build B (`VERSION=segura`) para tomar las capturas en la interfaz de Jenkins.
