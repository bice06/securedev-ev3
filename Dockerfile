# ==========================================
# Etapa 1: Versión VULNERABLE (código original del docente)
# ==========================================
FROM python:3.15-slim AS vulnerable

WORKDIR /app
COPY requirements-vulnerable.txt .
RUN pip install --no-cache-dir -r requirements-vulnerable.txt

COPY vulnerable/app.py vulnerable/init_db.py ./
RUN python init_db.py

EXPOSE 5000
ENV FLASK_APP=app.py
ENV FLASK_ENV=development
CMD ["flask", "run", "--host=0.0.0.0", "--port=5000"]

# ==========================================
# Etapa 2: Versión SEGURA (producción endurecida)
# ==========================================
FROM python:3.15-slim AS segura

ARG BUILD_NUMBER=local
ARG GIT_COMMIT=local
LABEL org.opencontainers.image.revision="${GIT_COMMIT}" \
      securedev.build="${BUILD_NUMBER}"

WORKDIR /app
COPY requirements-segura.txt .
RUN pip install --no-cache-dir -r requirements-segura.txt

RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin appuser
COPY --chown=appuser:appuser app.py init_db.py ./

ENV APP_DB_PATH=/tmp/app.db \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10001
EXPOSE 5000

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=2)" || exit 1

CMD ["sh", "-c", "python init_db.py && exec gunicorn --bind 0.0.0.0:5000 --workers 1 --threads 4 --access-logfile - app:app"]

# ==========================================
# Etapa 3: Imagen de PRUEBAS y ANÁLISIS (SAST / SCA / pytest)
# ==========================================
FROM python:3.15-slim AS test

WORKDIR /app
ENV PYTHONPATH=/app
COPY requirements-segura.txt requirements-dev.txt requirements-vulnerable.txt ./
RUN pip install --no-cache-dir -r requirements-segura.txt -r requirements-dev.txt

COPY app.py init_db.py ./
COPY tests/ ./tests/
COPY vulnerable/ ./vulnerable/

CMD ["pytest", "-v", "tests/test_security.py"]
