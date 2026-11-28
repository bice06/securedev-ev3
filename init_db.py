import os
import secrets
import sqlite3
from werkzeug.security import generate_password_hash

DB_PATH = os.environ.get("APP_DB_PATH", "app.db")


def crear_base_de_datos(db_path: str | None = None) -> None:
    target_db = db_path or os.environ.get("APP_DB_PATH", DB_PATH)
    admin_pw = os.environ.get("APP_ADMIN_PASSWORD")
    alumno_pw = os.environ.get("APP_ALUMNO_PASSWORD")

    if not admin_pw:
        admin_pw = secrets.token_urlsafe(16)
        print("AVISO: APP_ADMIN_PASSWORD no definida; se generó una contraseña aleatoria temporal.")
    if not alumno_pw:
        alumno_pw = secrets.token_urlsafe(16)
        print("AVISO: APP_ALUMNO_PASSWORD no definida; se generó una contraseña aleatoria temporal.")

    conexion = sqlite3.connect(target_db)
    cursor = conexion.cursor()

    cursor.execute("DROP TABLE IF EXISTS usuarios")
    cursor.execute(
        """
        CREATE TABLE usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            rol TEXT NOT NULL,
            bio TEXT DEFAULT ''
        )
        """
    )

    usuarios = [
        (
            "admin",
            generate_password_hash(admin_pw, method="scrypt"),
            "admin",
            "Cuenta de administrador del sistema.",
        ),
        (
            "alumno",
            generate_password_hash(alumno_pw, method="scrypt"),
            "user",
            "Soy un estudiante aprendiendo ciberseguridad.",
        ),
    ]

    cursor.executemany(
        "INSERT INTO usuarios (username, password_hash, rol, bio) VALUES (?, ?, ?, ?)",
        usuarios,
    )
    conexion.commit()
    conexion.close()
    print(f"Base de datos segura inicializada en {target_db}.")


if __name__ == "__main__":
    crear_base_de_datos()
