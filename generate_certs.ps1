# Генерація PKI для mTLS (Windows PowerShell). Потрібен openssl у PATH
# (наприклад, з Git for Windows: C:\Program Files\Git\usr\bin).
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "certs")

# 1. Root CA
openssl genrsa -out ca.key 4096
openssl req -x509 -new -nodes -key ca.key -sha256 -days 365 -subj "/CN=Secure-Alert-Root-CA" -out ca.crt

# 2. Сервер (SAN: localhost, 127.0.0.1)
openssl genrsa -out server.key 2048
openssl req -new -key server.key -subj "/CN=localhost" -out server.csr
"subjectAltName=DNS:localhost,IP:127.0.0.1`nextendedKeyUsage=serverAuth" | Out-File -Encoding ascii server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 365 -sha256 -extfile server.ext

# 3. Клієнт (CN=dispatcher-agent-01)
openssl genrsa -out client.key 2048
openssl req -new -key client.key -subj "/CN=dispatcher-agent-01" -out client.csr
"extendedKeyUsage=clientAuth" | Out-File -Encoding ascii client.ext
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out client.crt -days 365 -sha256 -extfile client.ext

Remove-Item server.csr, client.csr, server.ext, client.ext, ca.srl -ErrorAction SilentlyContinue

