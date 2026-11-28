import os
import re
import sqlite3
import tempfile

import pytest

from app import create_app, failed_attempts_by_ip
from init_db import crear_base_de_datos

TEST_ADMIN_PW = "Adm1n#Secure2026!"
TEST_ALUMNO_PW = "Alumn0#Secure2026!"


@pytest.fixture()
def client(monkeypatch):
    failed_attempts_by_ip.clear()
    fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(fd)

    monkeypatch.setenv("APP_ADMIN_PASSWORD", TEST_ADMIN_PW)
    monkeypatch.setenv("APP_ALUMNO_PASSWORD", TEST_ALUMNO_PW)
    monkeypatch.setenv("APP_SECRET_KEY", "test-secret-key-for-pytest-only-32bytes")

    crear_base_de_datos(db_path)
    app = create_app(db_path=db_path)
    app.config["TESTING"] = True

    with app.test_client() as test_client:
        yield test_client, db_path

    if os.path.exists(db_path):
        os.remove(db_path)


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None, "No se encontró el campo csrf_token en el formulario"
    return match.group(1)


def _login(test_client, username: str, password: str):
    return test_client.post(
        "/login",
        data={"username": username, "password": password},
        follow_redirects=False,
    )


def test_sqli_login_bloqueado(client):
    test_client, _ = client
    resp = _login(test_client, "admin' OR '1'='1", "x")
    assert resp.status_code == 401
    assert b"Acceso denegado" in resp.data


def test_xss_almacenado_escapado(client):
    test_client, _ = client
    resp = _login(test_client, "alumno", TEST_ALUMNO_PW)
    assert resp.status_code == 302

    dash = test_client.get("/dashboard")
    token = _extract_csrf(dash.get_data(as_text=True))

    payload = "<img src=x onerror=alert(document.cookie)>"
    upd = test_client.post(
        "/update_bio",
        data={"nueva_bio": payload, "csrf_token": token},
        follow_redirects=True,
    )
    body = upd.get_data(as_text=True)
    assert upd.status_code == 200
    assert payload not in body
    assert "&lt;img src=x onerror=alert(document.cookie)&gt;" in body


def test_csrf_sin_token_bloqueado(client):
    test_client, _ = client
    resp = _login(test_client, "alumno", TEST_ALUMNO_PW)
    assert resp.status_code == 302

    upd = test_client.post(
        "/update_bio",
        data={"nueva_bio": "ESTA CUENTA FUE HACKEADA"},
        follow_redirects=False,
    )
    assert upd.status_code == 403


def test_cookie_sesion_segura(client):
    test_client, _ = client
    resp = _login(test_client, "admin", TEST_ADMIN_PW)
    assert resp.status_code == 302
    set_cookie = resp.headers.get("Set-Cookie", "")
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie
    assert "user_session=admin" not in set_cookie


def test_fuerza_bruta_bloqueada_429(client):
    test_client, _ = client
    for _ in range(5):
        r = _login(test_client, "admin", "clave_incorrecta")
        assert r.status_code == 401

    blocked = _login(test_client, "admin", TEST_ADMIN_PW)
    assert blocked.status_code == 429


def test_passwords_hasheadas_en_bd(client):
    _, db_path = client
    conn = sqlite3.connect(db_path)
    rows = conn.execute("SELECT username, password_hash FROM usuarios").fetchall()
    conn.close()
    assert len(rows) == 2
    for _user, pw_hash in rows:
        assert pw_hash.startswith("scrypt:")
        assert TEST_ADMIN_PW not in pw_hash
        assert TEST_ALUMNO_PW not in pw_hash


def test_cabeceras_seguridad(client):
    test_client, _ = client
    resp = test_client.get("/login")
    assert resp.status_code == 200
    assert "Content-Security-Policy" in resp.headers
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert "Referrer-Policy" in resp.headers
    assert "Permissions-Policy" in resp.headers
    assert resp.headers.get("Server") == "SecureDev"


def test_endpoint_metricas_prometheus(client):
    test_client, _ = client
    test_client.get("/login")
    resp = test_client.get("/metrics")
    body = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "http_requests_total" in body
    assert "login_failed_total" in body
    assert "security_events_total" in body
