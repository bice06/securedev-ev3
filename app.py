from collections import defaultdict, deque
from datetime import timedelta
import hmac
import logging
import os
import re
import secrets
import sqlite3
import time

from flask import (
    Flask,
    g,
    jsonify,
    redirect,
    render_template_string,
    request,
    session,
    url_for,
)
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from werkzeug.security import check_password_hash

# --- Logging estructurado ---
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
logger = logging.getLogger("securedev")

# --- Métricas Prometheus ---
LOGIN_FAILED_TOTAL = Counter(
    "login_failed_total",
    "Total de intentos de inicio de sesión fallidos",
)
LOGIN_SUCCESS_TOTAL = Counter(
    "login_success_total",
    "Total de inicios de sesión exitosos",
)
SECURITY_EVENTS_TOTAL = Counter(
    "security_events_total",
    "Total de eventos de seguridad detectados",
    ["type"],
)
HTTP_REQUESTS_TOTAL = Counter(
    "http_requests_total",
    "Total de peticiones HTTP procesadas",
    ["method", "endpoint", "status"],
)
HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "http_request_duration_seconds",
    "Duración de peticiones HTTP en segundos",
    ["endpoint"],
)

# --- Patrones de validación y detección ---
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,32}$")
SQLI_RE = re.compile(
    r"('|--|;|\b(OR|AND|UNION|SELECT|DROP|INSERT|UPDATE|DELETE)\b)",
    re.IGNORECASE,
)
XSS_RE = re.compile(
    r"(<\s*script|onerror\s*=|onload\s*=|javascript:|<\s*img|<\s*svg)",
    re.IGNORECASE,
)

# --- Control anti fuerza bruta (5 intentos fallidos en 5 minutos por IP) ---
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_WINDOW_SECONDS = 300
failed_attempts_by_ip: dict[str, deque[float]] = defaultdict(deque)

# --- Plantillas Jinja2 con autoescape habilitado ---
LOGIN_HTML = """<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <title>Login - Sistema Académico</title>
</head>
<body>
  <h2>Login del Sistema Académico</h2>
  {% if error %}
  <p role="alert"><strong>{{ error }}</strong></p>
  {% endif %}
  <form method="post" action="{{ url_for('login') }}">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <label for="username">Usuario:</label>
    <input id="username" type="text" name="username" required maxlength="32"><br>
    <label for="password">Password:</label>
    <input id="password" type="password" name="password" required maxlength="128"><br>
    <button type="submit">Ingresar</button>
  </form>
</body>
</html>
"""

DASHBOARD_HTML = """<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <title>Panel - Sistema Académico</title>
</head>
<body>
  <h1>Panel de {{ datos['username'] }}</h1>
  <p><b>Rol:</b> {{ datos['rol'] }}</p>
  <p><b>Biografía:</b> {{ datos['bio'] }}</p>
  <hr>
  <h3>Actualizar Biografía</h3>
  <form action="{{ url_for('update_bio') }}" method="POST">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <input type="text" name="nueva_bio" placeholder="Escribe algo..." maxlength="280">
    <button type="submit">Guardar Cambios</button>
  </form>
  <br>
  <form action="{{ url_for('logout') }}" method="POST">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <button type="submit">Cerrar Sesión</button>
  </form>
</body>
</html>
"""

ERROR_HTML = """<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <title>Error {{ code }}</title>
</head>
<body>
  <h3>{{ message }}</h3>
  <a href="{{ url_for('login') }}">Volver</a>
</body>
</html>
"""


def create_app(db_path: str | None = None) -> Flask:
    app = Flask(__name__)

    secret_key = os.environ.get("APP_SECRET_KEY") or secrets.token_hex(32)
    app.config["SECRET_KEY"] = secret_key
    app.config["DB_PATH"] = db_path or os.environ.get("APP_DB_PATH", "app.db")
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = (
        os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"
    )
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)

    def get_db() -> sqlite3.Connection:
        if "db" not in g:
            conn = sqlite3.connect(app.config["DB_PATH"])
            conn.row_factory = sqlite3.Row
            g.db = conn
        return g.db

    @app.teardown_appcontext
    def close_db(_exc: BaseException | None) -> None:
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    def get_client_ip() -> str:
        return request.remote_addr or "unknown"

    def log_security_event(event_type: str, detail: str = "") -> None:
        SECURITY_EVENTS_TOTAL.labels(type=event_type).inc()
        logger.warning(
            "SECURITY_EVENT type=%s ip=%s path=%s detail=%s",
            event_type,
            get_client_ip(),
            request.path,
            detail,
        )

    def get_csrf_token() -> str:
        token = session.get("csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["csrf_token"] = token
        return token

    def validate_csrf_token() -> bool:
        expected = session.get("csrf_token", "")
        provided = request.form.get("csrf_token", "")
        if not expected or not provided:
            return False
        return hmac.compare_digest(expected, provided)

    def _prune_attempts(ip: str, now: float) -> deque[float]:
        attempts = failed_attempts_by_ip[ip]
        cutoff = now - LOCKOUT_WINDOW_SECONDS
        while attempts and attempts[0] < cutoff:
            attempts.popleft()
        return attempts

    def is_ip_blocked(ip: str) -> bool:
        attempts = _prune_attempts(ip, time.time())
        return len(attempts) >= MAX_FAILED_ATTEMPTS

    def register_failed_attempt(ip: str) -> None:
        now = time.time()
        attempts = _prune_attempts(ip, now)
        attempts.append(now)

    @app.context_processor
    def inject_csrf() -> dict[str, object]:
        return {"csrf_token": get_csrf_token}

    @app.before_request
    def before_request_timer() -> None:
        g.start_time = time.perf_counter()

    @app.after_request
    def apply_security_headers_and_metrics(response):
        # Cabeceras de seguridad (V8)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self'; object-src 'none'; frame-ancestors 'none'; "
            "base-uri 'self'; form-action 'self'"
        )
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = (
            "geolocation=(), microphone=(), camera=()"
        )
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Server"] = "SecureDev"

        # Métricas Prometheus (V10)
        endpoint = request.endpoint or "unknown"
        if endpoint != "metrics":
            HTTP_REQUESTS_TOTAL.labels(
                method=request.method,
                endpoint=endpoint,
                status=str(response.status_code),
            ).inc()
            elapsed = time.perf_counter() - getattr(g, "start_time", time.perf_counter())
            HTTP_REQUEST_DURATION_SECONDS.labels(endpoint=endpoint).observe(elapsed)

        return response

    @app.route("/health")
    def health():
        return jsonify({"status": "ok"}), 200

    @app.route("/metrics")
    def metrics():
        return generate_latest(), 200, {"Content-Type": CONTENT_TYPE_LATEST}

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            ip = get_client_ip()
            if is_ip_blocked(ip):
                log_security_event("brute_force_blocked", "IP bloqueada temporalmente")
                return (
                    render_template_string(
                        LOGIN_HTML,
                        error="Demasiados intentos fallidos. Intenta nuevamente en 5 minutos.",
                    ),
                    429,
                )

            user = (request.form.get("username") or "").strip()
            pw = request.form.get("password") or ""

            if SQLI_RE.search(user) or SQLI_RE.search(pw):
                log_security_event("sqli_attempt", f"username={user[:32]}")

            if not USERNAME_RE.match(user):
                LOGIN_FAILED_TOTAL.inc()
                register_failed_attempt(ip)
                log_security_event("invalid_input", "formato de usuario inválido")
                return render_template_string(LOGIN_HTML, error="Acceso denegado"), 401

            row = (
                get_db()
                .execute(
                    "SELECT id, username, password_hash, rol FROM usuarios WHERE username = ?",
                    (user,),
                )
                .fetchone()
            )

            if row is None or not check_password_hash(row["password_hash"], pw):
                LOGIN_FAILED_TOTAL.inc()
                register_failed_attempt(ip)
                logger.info("LOGIN_FAIL ip=%s user=%s", ip, user)
                return render_template_string(LOGIN_HTML, error="Acceso denegado"), 401

            # Inicio de sesión válido: limpiar sesión previa (evita session fixation)
            failed_attempts_by_ip.pop(ip, None)
            session.clear()
            session.permanent = True
            session["username"] = row["username"]
            session["rol"] = row["rol"]
            session["csrf_token"] = secrets.token_urlsafe(32)
            LOGIN_SUCCESS_TOTAL.inc()
            logger.info("LOGIN_OK ip=%s user=%s", ip, row["username"])
            return redirect(url_for("dashboard"))

        return render_template_string(LOGIN_HTML, error=None)

    @app.route("/dashboard")
    def dashboard():
        username = session.get("username")
        if not username:
            return redirect(url_for("login"))

        datos = (
            get_db()
            .execute(
                "SELECT username, rol, bio FROM usuarios WHERE username = ?",
                (username,),
            )
            .fetchone()
        )
        if datos is None:
            session.clear()
            return redirect(url_for("login"))

        return render_template_string(DASHBOARD_HTML, datos=datos)

    @app.route("/update_bio", methods=["POST"])
    def update_bio():
        username = session.get("username")
        if not username:
            log_security_event("csrf_blocked", "POST sin sesión en /update_bio")
            return (
                render_template_string(
                    ERROR_HTML, code=403, message="Acceso prohibido: token CSRF inválido"
                ),
                403,
            )

        if not validate_csrf_token():
            log_security_event("csrf_blocked", f"user={username}")
            return (
                render_template_string(
                    ERROR_HTML, code=403, message="Acceso prohibido: token CSRF inválido"
                ),
                403,
            )

        nueva_bio = (request.form.get("nueva_bio") or "").strip()[:280]
        if XSS_RE.search(nueva_bio):
            log_security_event("xss_attempt", f"user={username}")

        db = get_db()
        db.execute(
            "UPDATE usuarios SET bio = ? WHERE username = ?",
            (nueva_bio, username),
        )
        db.commit()
        return redirect(url_for("dashboard"))

    @app.route("/logout", methods=["GET", "POST"])
    def logout():
        if request.method == "POST" and not validate_csrf_token():
            log_security_event("csrf_blocked", "POST /logout sin token CSRF válido")
            return (
                render_template_string(
                    ERROR_HTML, code=403, message="Acceso prohibido: token CSRF inválido"
                ),
                403,
            )
        session.clear()
        return redirect(url_for("login"))

    @app.route("/")
    def home():
        return redirect(url_for("login"))

    @app.errorhandler(404)
    def handle_404(_err):
        return (
            render_template_string(ERROR_HTML, code=404, message="Recurso no encontrado"),
            404,
        )

    @app.errorhandler(500)
    def handle_500(_err):
        return (
            render_template_string(ERROR_HTML, code=500, message="Error interno del servidor"),
            500,
        )

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1", port=5000)
