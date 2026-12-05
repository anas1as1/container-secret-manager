#!/usr/bin/env bash
set -euo pipefail
umask 077

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
pki="$root/local/pki"
command -v openssl >/dev/null 2>&1 || { echo 'Ошибка: OpenSSL не найден.' >&2; exit 1; }
[[ -f "$pki/ca.key" && -f "$pki/ca.crt" ]] || { echo 'Ошибка: CA не найден.' >&2; exit 1; }
[[ "$(head -n 1 "$pki/ca.key")" == '-----BEGIN ENCRYPTED PRIVATE KEY-----' ]] || { echo 'Ошибка: ключ CA отсутствует или не зашифрован.' >&2; exit 1; }
[[ ! -e "$pki/server" && ! -L "$pki/server" && ! -e "$pki/clients" && ! -L "$pki/clients" ]] || { echo 'Ошибка: каталоги выпуска уже существуют; файлы не изменены.' >&2; exit 1; }
openssl verify -check_ss_sig -CAfile "$pki/ca.crt" "$pki/ca.crt" >/dev/null
openssl x509 -in "$pki/ca.crt" -noout -ext basicConstraints | grep 'CA:TRUE' >/dev/null || { echo 'Ошибка: сертификат не является CA.' >&2; exit 1; }

tmp="$(mktemp -d)"
trap 'rm -f -- "$tmp/ca.pub" "$tmp/cert.pub" "$tmp/server.ext" "$tmp/client.ext"; rmdir -- "$tmp"' EXIT
echo 'Введите парольную фразу CA для проверки ключа.'
openssl pkey -in "$pki/ca.key" -pubout -out "$tmp/ca.pub"
openssl x509 -in "$pki/ca.crt" -pubkey -noout > "$tmp/cert.pub"
cmp -s "$tmp/ca.pub" "$tmp/cert.pub" || { echo 'Ошибка: ключ CA не соответствует сертификату.' >&2; exit 1; }

cat > "$tmp/server.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:gateway
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
cat > "$tmp/client.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
mkdir -m 700 -- "$pki/server" "$pki/clients"
mkdir -m 700 -- "$pki/clients/shop-client" "$pki/clients/other-client"
trap 'echo "Выпуск прерван; существующие файлы сохранены для проверки." >&2' ERR

issue() {
    local name="$1" dir="$2" ext="$3" serial
    echo "Создание ключа и запроса: $name"
    openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$dir/$name.key"
    chmod 600 "$dir/$name.key"
    openssl req -new -sha256 -key "$dir/$name.key" -subj "/CN=$name" -out "$dir/$name.csr"
    serial="$(openssl rand -hex 16)"
    echo "Введите парольную фразу CA для подписи: $name"
    openssl x509 -req -in "$dir/$name.csr" -CA "$pki/ca.crt" -CAkey "$pki/ca.key" \
        -set_serial "0x01$serial" -days 365 -sha256 -extfile "$ext" -out "$dir/$name.crt"
    chmod 644 "$dir/$name.crt" "$dir/$name.csr"
    openssl pkey -in "$dir/$name.key" -pubout -out "$tmp/ca.pub"
    openssl x509 -in "$dir/$name.crt" -pubkey -noout > "$tmp/cert.pub"
    cmp -s "$tmp/ca.pub" "$tmp/cert.pub" || { echo 'Ошибка: ключ не соответствует сертификату.' >&2; return 1; }
}
issue gateway "$pki/server" "$tmp/server.ext"
issue shop-client "$pki/clients/shop-client" "$tmp/client.ext"
issue other-client "$pki/clients/other-client" "$tmp/client.ext"
openssl verify -purpose sslserver -verify_hostname gateway -CAfile "$pki/ca.crt" "$pki/server/gateway.crt"
openssl verify -purpose sslclient -CAfile "$pki/ca.crt" "$pki/clients/shop-client/shop-client.crt" "$pki/clients/other-client/other-client.crt"
trap - ERR
echo 'Сертификаты выпущены и проверены.'
