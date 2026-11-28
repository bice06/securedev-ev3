# Punto 5 – Documentación y Trazabilidad en SDLC

**Asignatura:** OCY1102 – Ciberseguridad en Desarrollo (Evaluación Parcial N°3)  
**Directorio de trabajo:** `02_Trabajo/`  
**Fecha de ejecución:** 28/11/2026

---

## 1. Mecanismos de trazabilidad implementados

Todas las actividades de seguridad a lo largo del ciclo de vida de desarrollo (SDLC) quedan registradas y vinculadas entre código, imagen, build y producción:

1. **Control de versiones (Git):** cada hito está separado en commits atómicos con hash único, autor (`Benjamín Campos`), fecha y mensaje descriptivo. Todo el entorno (`Dockerfile`, `Jenkinsfile`, `docker-compose.yml`, configuración de Prometheus/Grafana y `.github/dependabot.yml`) está versionado como código.
2. **Etiquetado de imágenes Docker:** el `Dockerfile` (etapa `segura`) recibe `BUILD_NUMBER` y `GIT_COMMIT` como argumentos de construcción y los grava en las etiquetas OCI `org.opencontainers.image.revision` y `securedev.build`.
3. **Pipeline CI/CD en Jenkins (`Jenkinsfile`):**
   - Etapa `1. Checkout` registra commit corto, autor y mensaje.
   - Etapas `3` a `7` guardan las salidas completas en `reportes/` (`bandit.txt`, `pip-audit.txt`, `pytest.txt`, `zap-report.html`, `zap-report.json`, `zap-summary.txt`).
   - Etapa `8. Reportes y Trazabilidad` genera `reportes/trazabilidad.txt` con build, fecha UTC, versión, modo ZAP, commit, autor, mensaje, imagen y resumen de ZAP, y archiva todos los artefactos con *fingerprint* para auditoría.
4. **Producción (observabilidad):** logs estructurados `SECURITY_EVENT` en `app-prod` y métricas históricas recolectadas cada `5s` por Prometheus y visualizadas en Grafana.

---

## 2. Historial real de commits en `02_Trabajo/`

| Hash | Mensaje | Alcance |
|---|---|---|
| `c6ad4db` | `chore: agrega codigo original vulnerable del docente` | Respaldo intacto en `vulnerable/`, `.gitignore`, `.gitattributes`, `requirements-vulnerable.txt`. |
| `283bdbc` | `fix: corrige SQLi, XSS, CSRF, sesion, passwords y debug` | `app.py`, `init_db.py`, `requirements-segura.txt`, `requirements-dev.txt`, `tests/test_security.py`. |
| `f731f47` | `ci: agrega Dockerfile multi-etapa, Docker Compose y pipeline Jenkins con OWASP ZAP` | `Dockerfile`, `jenkins/Dockerfile`, `docker-compose.yml`, `Jenkinsfile`. |
| `a491a41` | `docs: documenta paso a paso de punto 1 y punto 2` | `punto_1.md`, `punto_2.md`. |
| `7787ef4` | `feat: agrega monitorizacion Prometheus, Grafana, alertas y documentacion punto 3` | Prometheus, Grafana provisioning/dashboard/alertas, scripts de simulación, ajuste gunicorn 1 worker, `punto_3.md`. |
| `44aa0d2` | `deps: configura Dependabot para pip e imagenes Docker` | `.github/dependabot.yml`. |

---

## 3. Matriz de trazabilidad de vulnerabilidades (`V1` – `V11`)

*(La columna **Build Jenkins** se completa con el N° real al ejecutar Build A y Build B en Jenkins).*

| ID | Vulnerabilidad | Detectada por | Commit de corrección | Verificación automatizada / evidencia | Build Jenkins |
|---|---|---|---|---|---|
| V1 | SQL Injection | Revisión manual, Bandit `B608`, OWASP ZAP (CWE-89) | `283bdbc` | `pytest::test_sqli_login_bloqueado` + Bandit 0 + ZAP 0 High + Grafana `sqli_attempt` | `#__` |
| V2 | XSS almacenado | Revisión manual, pruebas HTTP | `283bdbc` | `pytest::test_xss_almacenado_escapado` + cabecera CSP | `#__` |
| V3 | CSRF en `/update_bio` | Revisión manual, `archivo.html`, pruebas HTTP | `283bdbc` | `pytest::test_csrf_sin_token_bloqueado` + Grafana `csrf_blocked` | `#__` |
| V4 | Cookie de sesión en texto plano | Revisión manual, pruebas HTTP | `283bdbc` | `pytest::test_cookie_sesion_segura` (`HttpOnly`, `SameSite=Lax`, firmada) | `#__` |
| V5 | Contraseñas en texto plano | Revisión manual | `283bdbc` | `pytest::test_passwords_hasheadas_en_bd` (`scrypt`) | `#__` |
| V6 | Credenciales débiles fijas | Revisión manual | `283bdbc` | Variables de entorno inyectadas por Jenkins Credentials (`Jenkinsfile`, `f731f47`) | `#__` |
| V7 | Modo debug activo | Revisión manual, Bandit `B201` | `283bdbc` / `f731f47` | Bandit 0 + `gunicorn` en `Dockerfile` + páginas genéricas 404/500 | `#__` |
| V8 | Falta de cabeceras de seguridad | OWASP ZAP (2 Medias + 6 Bajas) | `283bdbc` | `pytest::test_cabeceras_seguridad` + ZAP `segura` (0 alertas de cabeceras) | `#__` |
| V9 | Sin protección contra fuerza bruta | Revisión manual, pruebas HTTP | `283bdbc` / `7787ef4` | `pytest::test_fuerza_bruta_bloqueada_429` + Grafana alerta `firing` (`18` bloqueos) | `#__` |
| V10 | Sin registro ni monitorización | Revisión manual | `283bdbc` / `7787ef4` | `pytest::test_endpoint_metricas_prometheus` + Prometheus `UP` + 27 logs `SECURITY_EVENT` | `#__` |
| V11 | Dependencias sin fijar / vulnerables | `pip-audit` (34 CVEs en vulnerable; `PYSEC-2026-4312` en Werkzeug 3.1.6) | `283bdbc` / `44aa0d2` | `pip-audit` 0 CVEs en `requirements-segura.txt` + `.github/dependabot.yml` | `#__` |

---

## 4. Pasos finales para completar la entrega (GitHub + Jenkins + Informe)

1. Crear el repositorio en GitHub (ej. `securedev-ev3`) y subir el repositorio local de `02_Trabajo/`:
   ```powershell
   git remote add origin https://github.com/<tu-usuario>/securedev-ev3.git
   git push -u origin main
   ```
2. Levantar el stack completo incluyendo Jenkins:
   ```powershell
   docker compose up -d --build
   ```
3. Configurar en Jenkins (`http://localhost:8080`):
   - Credenciales (*Secret text*): `app-secret-key`, `app-admin-password`, `app-alumno-password`.
   - Job de tipo *Pipeline* → *Pipeline script from SCM* (Git → URL de tu repo, rama `*/main`, Script Path `Jenkinsfile`).
4. Ejecutar **Build A** (`VERSION=vulnerable`, `ZAP_MODE=full`) y **Build B** (`VERSION=segura`, `ZAP_MODE=full`).
5. Tomar las capturas de pantalla pendientes (Jenkins, GitHub/Dependabot, reportes ZAP, Prometheus, Grafana y terminal) y consolidar el informe final en el formato Eva3 usando `punto_1.md` a `punto_5.md`.
