$ErrorActionPreference = "Stop"

$ConfPath = "d:\UAS_Kriptografi\broker\mosquitto.conf"
$CertPath = "d:\UAS_Kriptografi\broker\certs\server.crt"

if (-not (Test-Path $CertPath)) {
    Write-Host "Sertifikat TLS belum dibuat. Menjalankan generate_certs.py..." -ForegroundColor Yellow
    python "d:\UAS_Kriptografi\broker\generate_certs.py"
}

$MosquittoExe = $null
$Cmd = Get-Command mosquitto -ErrorAction SilentlyContinue
if ($Cmd) {
    $MosquittoExe = $Cmd.Source
} else {
    $Candidates = @(
        "d:\UAS_Kriptografi\broker\mosquitto\mosquitto.exe",
        "C:\Program Files\mosquitto\mosquitto.exe",
        "C:\Program Files (x86)\mosquitto\mosquitto.exe"
    )
    foreach ($c in $Candidates) {
        if (Test-Path $c) {
            $MosquittoExe = $c
            break
        }
    }
}

if (-not $MosquittoExe) {
    Write-Host "[ERROR] mosquitto.exe tidak ditemukan." -ForegroundColor Red
    Write-Host "Unduh installer Windows Mosquitto dari: https://mosquitto.org/download/" -ForegroundColor Yellow
    exit 1
}

Write-Host "Menjalankan Mosquitto Broker (1883 Plaintext & 8883 TLS)..." -ForegroundColor Cyan
& $MosquittoExe -c $ConfPath -v
