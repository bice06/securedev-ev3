# Punto 2 – Pruebas Automatizadas de Seguridad (OWASP ZAP)

**Asignatura:** OCY1102 – Ciberseguridad en Desarrollo (Evaluación Parcial N°3)  
**Directorio de trabajo:** `02_Trabajo/`  
**Fecha de ejecución:** 28/11/2026

---

## 1. Integración de OWASP ZAP en el pipeline de Jenkins

Se actualizó `Jenkinsfile` (commit `f731f47`) para incorporar pruebas dinámicas de seguridad (**DAST**) de forma automatizada:

1. **Parámetro `ZAP_MODE`:** permite seleccionar entre:
   - `full`: ejecuta `zap-full-scan.py -m 2` (spider + escaneo activo para detectar vulnerabilidades como SQL Injection o XSS).
   - `baseline`: ejecuta `zap-baseline.py -m 1` (análisis pasivo rápido).
2. **Etapa `7. DAST - OWASP ZAP`:**
   - Lanza el contenedor oficial `ghcr.io/zaproxy/zaproxy:stable` dentro de la red Docker `devsecops` apuntando al contenedor recién desplegado (`http://app-prod:5000`).
   - Genera `zap-report.html` y `zap-report.json` dentro de `/zap/wrk` y los copia a `reportes/`.
   - Parsea `zap-report.json` con Python para contar alertas por severidad (`Altas`, `Medias`, `Bajas`, `Info`) y guarda el resumen en `reportes/zap-summary.txt`.
   - **Quality gate:** si `VERSION == 'segura'` y existen alertas de riesgo **Alto** (`Altas > 0`), marca el build como `UNSTABLE`.
3. **Etapa `8. Reportes y Trazabilidad`:**
   - Incluye el resumen de ZAP en `reportes/trazabilidad.txt`.
   - Archiva los artefactos (`reportes/*`) con *fingerprint* y publica `zap-report.html` como *Reporte OWASP ZAP* (si el plugin *HTML Publisher* está instalado).

Se excluyó la carpeta local de pruebas `reportes_zap/` en `.gitignore` para no versionar archivos HTML generados localmente.

---

## 2. Ejecución real de OWASP ZAP sobre ambos escenarios

Se descargó la imagen `ghcr.io/zaproxy/zaproxy:stable` y se ejecutó `zap-full-scan.py -m 2 -t http://app-prod:5000 -r zap-report.html -J zap-report.json -I` dentro de la red Docker `devsecops` contra:

- **Escenario A (`VERSION=vulnerable`):** `securedev-app:vulnerable-local`  
  Reportes guardados en `reportes_zap/vulnerable/zap-report.html` y `zap-report.json`.
- **Escenario B (`VERSION=segura`):** `securedev-app:segura-local`  
  Reportes guardados en `reportes_zap/segura/zap-report.html` y `zap-report.json`.

---

## 3. Comparativa real de resultados (Escenario A vs Escenario B)

### Resumen de alertas únicas por nivel de riesgo

| Versión escaneada | Alto (High) | Medio (Medium) | Bajo (Low) | Informativo (Info) |
|---|---:|---:|---:|---:|
| **Escenario A (`vulnerable`)** | **1** | **2** | **6** | 4 |
| **Escenario B (`segura`)** | **0** | **1** | **1** | 5 |

### Detalle de alertas encontradas y acciones tomadas

| Alerta de OWASP ZAP | Riesgo | CWE | Escenario A (`vulnerable`) | Escenario B (`segura`) | Acción de mitigación / análisis |
|---|---|---|---|---|---|
| SQL Injection | **Alto** | CWE-89 | Detectada (2 inst.) en `/login` (`param=password`, ataque `'`) | **No detectada** | Mitigada con consultas parametrizadas `?` y validación de entrada (V1). |
| Content Security Policy (CSP) Header Not Set | **Medio** | CWE-693 | Detectada (4 inst.) | **No detectada** | Mitigada agregando cabecera `Content-Security-Policy` restrictiva (V8). |
| Missing Anti-clickjacking Header | **Medio** | CWE-1021 | Detectada (1 inst.) | **No detectada** | Mitigada con `X-Frame-Options: DENY` y `frame-ancestors 'none'` (V8). |
| Cross-Origin-Embedder-Policy Header Missing or Invalid | Bajo | CWE-693 | Detectada (1 inst.) | **No detectada** | Mitigada agregando `COEP: require-corp` (V8). |
| Cross-Origin-Opener-Policy Header Missing or Invalid | Bajo | CWE-693 | Detectada (1 inst.) | **No detectada** | Mitigada agregando `COOP: same-origin` (V8). |
| Cross-Origin-Resource-Policy Header Missing or Invalid | Bajo | CWE-693 | Detectada (1 inst.) | **No detectada** | Mitigada agregando `CORP: same-origin` (V8). |
| Permissions Policy Header Not Set | Bajo | CWE-693 | Detectada (4 inst.) | **No detectada** | Mitigada agregando `Permissions-Policy` (V8). |
| Server Leaks Version Information (`Server` header) | Bajo | CWE-497 | Detectada (5 inst.) | **No detectada** | Mitigada sirviendo con `gunicorn` y cabecera genérica `Server: SecureDev` (V7/V8). |
| X-Content-Type-Options Header Missing | Bajo | CWE-693 | Detectada (1 inst.) | **No detectada** | Mitigada agregando `X-Content-Type-Options: nosniff` (V8). |
| HTTP Only Site | **Medio** | CWE-311 | No reportada (redirigía) | Detectada (1 inst.) en `http://app-prod:5000/` | **Riesgo aceptado en laboratorio local:** el contenedor escucha en HTTP interno dentro de la red Docker `devsecops`. En producción se mitiga con TLS/HTTPS en reverse proxy (Nginx/Traefik), `SESSION_COOKIE_SECURE=true` y cabecera `HSTS`. |
| Cookie Slack Detector | Bajo | CWE-205 | No detectada | Detectada (1 inst.) en `/login` | **Riesgo aceptado (comportamiento esperado):** `/login` emite la cookie `session` firmada (`HttpOnly`, `SameSite=Lax`) para almacenar el token CSRF del formulario; omitir la cookie no cambia el HTML público del login. |

*(En ambos escenarios ZAP también reportó hallazgos meramente **Informativos** como `Authentication Request Identified`, `Non-Storable Content`, `Session Management Response Identified` y `User Agent Fuzzer`, que no representan vulnerabilidades).*

---

## 4. Conclusión técnica del Punto 2

- Todas las vulnerabilidades de seguridad reales detectadas por OWASP ZAP en el código original (la alerta **Alta** de `SQL Injection`, las 2 **Medias** de cabeceras CSP/Anti-clickjacking y las 6 **Bajas** de cabeceras y fuga de versión de servidor) quedaron **eliminadas por completo** en la versión segura.
- En el Escenario B (`segura`), OWASP ZAP aprobó **140 reglas** (`PASS: 140`, `FAIL-NEW: 0`, **0 alertas de riesgo Alto**), cumpliendo el *quality gate* definido en `Jenkinsfile`.
- Los reportes HTML reales listos para revisar y tomar capturas se encuentran en:
  - `02_Trabajo/reportes_zap/vulnerable/zap-report.html`
  - `02_Trabajo/reportes_zap/segura/zap-report.html`
