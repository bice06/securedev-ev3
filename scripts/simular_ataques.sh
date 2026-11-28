#!/usr/bin/env bash
# Script de verificación de monitorización en entorno local (http://127.0.0.1:5000)
set -u

URL="${1:-http://127.0.0.1:5000}"

echo "=== 1. Probando 3 intentos de SQL Injection en /login ==="
for i in 1 2 3; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$URL/login" \
    --data-urlencode "username=admin' OR '1'='1" \
    --data-urlencode "password=x")
  echo "  SQLi #$i -> HTTP $CODE"
done

echo "=== 2. Probando 20 intentos de fuerza bruta contra admin ==="
for i in $(seq 1 20); do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$URL/login" \
    --data-urlencode "username=admin" \
    --data-urlencode "password=clave_incorrecta_$i")
  echo "  Fuerza bruta #$i -> HTTP $CODE"
done

echo "=== 3. Probando 3 envíos CSRF sin token en /update_bio ==="
for i in 1 2 3; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$URL/update_bio" \
    --data-urlencode "nueva_bio=ESTA CUENTA FUE HACKEADA")
  echo "  CSRF #$i -> HTTP $CODE"
done

echo "=== Simulación finalizada ==="
