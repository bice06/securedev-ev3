param(
    [string]$Url = "http://127.0.0.1:5000"
)

function Send-Post([string]$Path, [hashtable]$Body) {
    try {
        $resp = Invoke-WebRequest -UseBasicParsing -Method Post -Uri "$Url$Path" -Body $Body -MaximumRedirection 0 -ErrorAction Stop
        return [int]$resp.StatusCode
    } catch {
        if ($_.Exception.Response) {
            return [int]$_.Exception.Response.StatusCode
        }
        return 0
    }
}

Write-Host "=== 1. Probando 3 intentos de SQL Injection en /login ==="
1..3 | ForEach-Object {
    $code = Send-Post "/login" @{ username = "admin' OR '1'='1"; password = "x" }
    Write-Host "  SQLi #$_ -> HTTP $code"
}

Write-Host "=== 2. Probando 20 intentos de fuerza bruta contra admin ==="
1..20 | ForEach-Object {
    $code = Send-Post "/login" @{ username = "admin"; password = "clave_incorrecta_$_" }
    Write-Host "  Fuerza bruta #$_ -> HTTP $code"
}

Write-Host "=== 3. Probando 3 envíos CSRF sin token en /update_bio ==="
1..3 | ForEach-Object {
    $code = Send-Post "/update_bio" @{ nueva_bio = "ESTA CUENTA FUE HACKEADA" }
    Write-Host "  CSRF #$_ -> HTTP $code"
}

Write-Host "=== Simulación finalizada ==="
