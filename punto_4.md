# Punto 4 – Gestión de Dependencias

**Asignatura:** OCY1102 – Ciberseguridad en Desarrollo (Evaluación Parcial N°3)  
**Directorio de trabajo:** `02_Trabajo/`  
**Fecha de ejecución:** 28/11/2026

---

## 1. Diagnóstico inicial

El proyecto original entregado por el docente (`vulnerable/README.txt`) indicaba instalar dependencias con `pip install flask`, sin archivo `requirements.txt`, sin versiones fijadas (*pinning*) y sin control automatizado de vulnerabilidades conocidas (CVE).

Para evidenciar el riesgo, se creó `requirements-vulnerable.txt` con versiones antiguas (`Flask==2.0.1`, `Werkzeug==2.0.1`, `Jinja2==3.0.1`, `itsdangerous==2.0.1`, `click==8.0.1`, `MarkupSafe==2.0.1`) y se auditó con `pip-audit`, arrojando **34 vulnerabilidades conocidas en 3 paquetes** (`flask`, `werkzeug`, `jinja2`).

---

## 2. Controles implementados

| Control | Implementación en `02_Trabajo/` |
|---|---|
| Fijado exacto de versiones (*pinning*) | `requirements-segura.txt` con versión exacta de paquetes directos y transitivos (`==`). |
| Separación de entornos | Herramientas de análisis y pruebas (`pytest==9.0.2`, `bandit==1.9.3`, `pip-audit==2.10.0`) aisladas en `requirements-dev.txt`, excluidas de la imagen de producción. |
| Escaneo automático SCA en CI/CD | Etapa `4. SCA - Dependencias (pip-audit)` en `Jenkinsfile`; si `VERSION=segura` presenta algún CVE, el pipeline falla (*quality gate*). |
| Actualizaciones automáticas con Dependabot | `.github/dependabot.yml` (commit `44aa0d2`): revisión semanal (lunes 09:00 `America/Santiago`) de paquetes `pip` en `/` e imágenes base `docker` en `/` y `/jenkins`, abriendo Pull Requests etiquetados (`dependencies`, `security`/`docker`) que pasan por el pipeline antes de integrarse. |
| Endurecimiento de imagen base | `python:3.12-slim` en target `segura` con usuario sin privilegios (`uid 10001`). |

---

## 3. Actualizaciones realizadas y verificación sin nuevas vulnerabilidades

| Paquete | Versión vulnerable | Versión segura fijada | Rol |
|---|---|---|---|
| `Flask` | `2.0.1` | `3.1.3` | Framework web |
| `Werkzeug` | `2.0.1` | `3.1.9` | WSGI y utilidades de seguridad (`scrypt`) |
| `Jinja2` | `3.0.1` | `3.1.6` | Motor de plantillas con autoescape |
| `itsdangerous` | `2.0.1` | `2.2.0` | Firma criptográfica de cookies de sesión |
| `click` | `8.0.1` | `8.3.1` | CLI de Flask |
| `MarkupSafe` | `2.0.1` | `3.0.3` | Escapado seguro de HTML |
| `blinker` | — | `1.9.0` | Señales (dependencia de Flask 3) |
| `gunicorn` | — | `25.1.0` | Servidor WSGI de producción (sin `debug`) |
| `packaging` | — | `26.0` | Dependencia de soporte |
| `prometheus-client` | — | `0.24.1` | Exposición de métricas `/metrics` |

### Caso real de parcheo durante la verificación
1. Al ejecutar `pip-audit -r requirements-segura.txt` con `Werkzeug==3.1.6`, la herramienta detectó **`PYSEC-2026-4312`** (versión corregida: `3.1.9`).
2. Se actualizó `Werkzeug==3.1.9` en `requirements-segura.txt` y se reconstruyó la imagen.
3. **Verificación integral de que las actualizaciones no introdujeron nuevas vulnerabilidades ni regresiones:**
   - `pip-audit -r requirements-segura.txt` → **`No known vulnerabilities found`** (exit code `0`).
   - `bandit -r app.py init_db.py` → **`No issues identified.`** (exit code `0`).
   - `pytest -v tests/test_security.py` → **`8 passed in 1.87s`** (exit code `0`).
   - OWASP ZAP (`zap-full-scan.py`) → **0 alertas de riesgo Alto** (`PASS: 140`).

---

## 4. Política de gestión de riesgos y procedimiento de parcheo

### Plazos máximos por severidad (CVSS)

| Severidad (CVSS) | Plazo máximo | Acción |
|---|---|---|
| Crítica (9.0 – 10.0) | 24 horas | Parche inmediato; si no existe fix, mitigación temporal o retiro del componente. |
| Alta (7.0 – 8.9) | 7 días | Actualización en el siguiente despliegue. |
| Media (4.0 – 6.9) | 30 días | Planificada en el sprint. |
| Baja (< 4.0) | 90 días | Ciclo normal de mantención. |

### Procedimiento de parcheo
1. `pip-audit` o Dependabot detecta una vulnerabilidad conocida.
2. Se revisa la versión corregida (*Fix Versions*) y posibles cambios incompatibles.
3. Se actualiza la versión fijada en `requirements-segura.txt` (en una rama o PR de Dependabot).
4. El pipeline ejecuta automáticamente `Build`, `SAST (Bandit)`, `SCA (pip-audit)`, `pytest` y `DAST (OWASP ZAP)`.
5. Si todos los *quality gates* aprueban, se integra a `main` y se despliega.
6. El cambio queda registrado mediante commit Git y `trazabilidad.txt`.
