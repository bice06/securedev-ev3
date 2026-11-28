# Punto 3 – Monitorización del Entorno de Producción

**Asignatura:** OCY1102 – Ciberseguridad en Desarrollo (Evaluación Parcial N°3)  
**Directorio de trabajo:** `02_Trabajo/`  
**Fecha de ejecución:** 28/11/2026

---

## 1. Arquitectura y configuración de monitorización

Se configuró la monitorización del entorno de producción como código dentro de `02_Trabajo/` utilizando imágenes oficiales (`prom/prometheus:latest` y `grafana/grafana:latest`) en la red Docker `devsecops`:

| Archivo | Propósito |
|---|---|
| `monitoring/prometheus/prometheus.yml` | Scrape cada `5s` al job `securedev-app` en `app-prod:5000/metrics`. |
| `monitoring/grafana/provisioning/datasources/prometheus.yml` | Aprovisiona automáticamente el datasource `Prometheus` (`http://prometheus:9090`, predeterminado). |
| `monitoring/grafana/provisioning/dashboards/dashboard.yml` | Carga automáticamente los dashboards desde `/var/lib/grafana/dashboards`. |
| `monitoring/grafana/dashboards/securedev-security.json` | Dashboard **"SecureDev - Monitorización de Seguridad"** (refresco cada `5s`) con 8 paneles: estado de la app, logins fallidos (5 min), eventos de seguridad (5 min), bloqueos por fuerza bruta (5 min), logins exitosos vs fallidos, eventos de seguridad por tipo, peticiones por código HTTP y latencia p95. |
| `monitoring/grafana/provisioning/alerting/alerts.yml` | Regla de alerta **"Posible fuerza bruta"** (`severity: high`), evaluada cada `10s`, condición `(sum(increase(login_failed_total[5m])) or vector(0)) + (sum(increase(security_events_total{type="brute_force_blocked"}[5m])) or vector(0)) > 5`. |
| `docker-compose.yml` | Incorpora los servicios `prometheus` (puerto `9090`) y `grafana` (puerto `3000`, credenciales locales `admin`/`admin`) junto a `jenkins`. |
| `scripts/simular_ataques.sh` y `scripts/simular_ataques.ps1` | Scripts de prueba controlada en entorno local (`http://127.0.0.1:5000`) que envían 3 intentos de SQLi, 20 intentos de fuerza bruta contra `admin` y 3 envíos CSRF sin token. |

**Ajustes técnicos verificados durante la implementación:**
- Se ajustó `gunicorn` a `--workers 1 --threads 4` en `Dockerfile` para mantener un registro único y consistente de contadores Prometheus y de la ventana de bloqueo anti fuerza bruta en memoria.
- Se ajustó el intervalo de evaluación de la regla de alerta en Grafana a `10s` (múltiplo del scheduler de 10s requerido por Grafana 13.3.2).

---

## 2. Verificación en tiempo real (antes y durante la simulación)

Se levantó el stack (`prometheus`, `grafana` y `app-prod` en versión `segura`) y se verificó:

1. **Prometheus (`http://localhost:9090`):** target `securedev-app` (`app-prod:5000`) en estado **`UP`** (`up{job="securedev-app"} = 1`).
2. **Grafana (`http://localhost:3000`):** versión `13.3.2`, base de datos `ok`, datasource `Prometheus` conectado y dashboard `SecureDev - Monitorización de Seguridad` cargado automáticamente.
3. **Ejecución de `scripts/simular_ataques.ps1` (28/11/2026 ~18:44 hora local / 21:44 UTC):**
   - 3 intentos de SQLi en `/login` → `HTTP 401` (3/3 bloqueados).
   - 20 intentos de fuerza bruta contra `admin` → intentos `#1` y `#2` devolvieron `HTTP 401` (completando los 5 fallos junto a los 3 de SQLi); intentos `#3` al `#20` devolvieron `HTTP 429` (18 bloqueos automáticos).
   - 3 intentos CSRF sin token en `/update_bio` → `HTTP 403` (3/3 rechazados).

### Métricas reales registradas en Prometheus / Grafana

| Panel / Métrica | Valor normal (antes) | Valor tras la simulación | Interpretación |
|---|---:|---:|---|
| Estado de la app (`up{job="securedev-app"}`) | `1` (UP) | `1` (UP) | La aplicación siguió disponible durante todo el ataque. |
| Logins fallidos (`login_failed_total`) | `0` | `5` | Al 5° intento fallido se activó el bloqueo por IP. |
| Bloqueos por fuerza bruta (`brute_force_blocked`) | `0` | `18` | 18 respuestas `HTTP 429`: el control anti fuerza bruta contuvo el ataque. |
| Eventos por tipo (`security_events_total`) | `0` | `sqli_attempt: 3`, `invalid_input: 3`, `brute_force_blocked: 18`, `csrf_blocked: 3` | Total de 27 eventos clasificados por tipo. |
| Peticiones por código (`http_requests_total`) | `200` (health) | `200: 9`, `401: 5`, `403: 3`, `429: 18` | Patrón claro de intento automatizado contenido. |
| Alerta **"Posible fuerza bruta"** | `normal` | **`firing`** (`health=ok`) | La alerta se disparó automáticamente en Grafana. |

---

## 3. Registro de actividades e incidentes detectados

### Registro de actividades (28/11/2026)

| Hora (local) | Actividad | Herramienta | Resultado |
|---|---|---|---|
| 18:42 | Verificación de targets y disponibilidad | Prometheus (`:9090`) | `securedev-app` en estado `UP`. |
| 18:43 | Verificación de datasource, dashboard y alerta | Grafana (`:3000`) | Datasource `Prometheus` operativo, dashboard y regla cargados. |
| 18:44 | Simulación controlada de ataques y monitoreo | `scripts/simular_ataques.ps1` + Grafana | 3 incidentes detectados y alerta `Posible fuerza bruta` en estado `firing`. |
| 18:44 | Revisión de logs estructurados de seguridad | `docker logs app-prod` | 27 líneas `SECURITY_EVENT` registradas con timestamp, tipo, IP (`172.18.0.1`), ruta y detalle. |

### Incidentes de seguridad detectados y respuesta aplicada

| ID | Incidente | Detección | Severidad | Respuesta / acción tomada | Estado |
|---|---|---|---|---|---|
| INC-01 | Intento de SQL Injection en `/login` (3 intentos) | Evento `sqli_attempt` (`3`) en Grafana y `docker logs app-prod` | Alta | Contenida automáticamente por consulta parametrizada y validación regex (`HTTP 401`). Se confirmó en logs que no hubo `LOGIN_OK`. Se recomienda bloqueo de IP en firewall/WAF. | Cerrado |
| INC-02 | Ataque de fuerza bruta contra `admin` (20 intentos) | Alerta **"Posible fuerza bruta"** en estado `firing` + 18 bloqueos `brute_force_blocked` | Alta | Bloqueo automático por IP (`HTTP 429` durante 5 min tras el 5° fallo). Se verificó ausencia de accesos exitosos; se recomienda rotación de credenciales y MFA en producción. | Cerrado |
| INC-03 | Intento de CSRF en `/update_bio` (3 envíos sin token) | Evento `csrf_blocked` (`3`) y respuestas `HTTP 403` | Media | Rechazado automáticamente por validación de sesión y token CSRF. Se verificó que no hubo cambios en la base de datos. | Cerrado |

**Ejemplo real de logs capturados (`docker logs app-prod`):**
```text
2026-11-28 21:44:02,786 WARNING SECURITY_EVENT type=sqli_attempt ip=172.18.0.1 path=/login detail=username=admin' OR '1'='1
2026-11-28 21:44:02,985 WARNING SECURITY_EVENT type=brute_force_blocked ip=172.18.0.1 path=/login detail=IP bloqueada temporalmente
```

---

## 4. Accesos locales para capturas de pantalla

- **Aplicación segura:** `http://localhost:5000/login`
- **Prometheus Targets:** `http://localhost:9090/targets`
- **Grafana:** `http://localhost:3000` (usuario `admin`, contraseña `admin`) → Dashboard **"SecureDev - Monitorización de Seguridad"** y menú **Alerting > Alert rules**.
- Para volver a disparar el tráfico en vivo al sacar capturas:
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\scripts\simular_ataques.ps1
  ```
