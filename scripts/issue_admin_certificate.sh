#!/usr/bin/env bash
set -euo pipefail
umask 077

root="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
pki="${CSM_PKI_DIR:-$root/local/pki}"
destination="$pki/admin"

command -v openssl >/dev/null || { echo 'OpenSSL не найден.' >&2; exit 1; }
[[ -r "$pki/ca.crt" && -r "$pki/ca.key" ]] || { echo 'Локальный CA не найден.' >&2; exit 1; }
[[ "$(head -n 1 "$pki/ca.key")" == '-----BEGIN ENCRYPTED PRIVATE KEY-----' ]] || {
    echo 'Ключ CA должен быть зашифрован.' >&2; exit 1;
}
[[ ! -e "$destination" && ! -L "$destination" ]] || {
    echo 'Сертификат панели уже подготовлен. Файлы сохранены.' >&2; exit 1;
}
openssl verify -check_ss_sig -CAfile "$pki/ca.crt" "$pki/ca.crt" >/dev/null

stage="$(mktemp -d -- "$pki/.admin-XXXXXXXX")"
cleanup() {
    if [[ -d "$stage" ]]; then
        rm -f -- "$stage/admin-web.key" "$stage/admin-web.crt" "$stage/request.csr" "$stage/server.ext"
        rmdir -- "$stage"
    fi
}
trap cleanup EXIT

cat > "$stage/server.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF

openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$stage/admin-web.key"
openssl req -new -sha256 -key "$stage/admin-web.key" -subj '/CN=localhost' -out "$stage/request.csr"
serial="$(openssl rand -hex 16)"
echo 'Введи парольную фразу CA для подписи сертификата панели.'
openssl x509 -req -sha256 -days 365 -in "$stage/request.csr" -extfile "$stage/server.ext" \
    -CA "$pki/ca.crt" -CAkey "$pki/ca.key" -set_serial "0x01$serial" -out "$stage/admin-web.crt"
openssl verify -purpose sslserver -verify_hostname localhost -CAfile "$pki/ca.crt" "$stage/admin-web.crt" >/dev/null
openssl verify -purpose sslserver -verify_ip 127.0.0.1 -CAfile "$pki/ca.crt" "$stage/admin-web.crt" >/dev/null
# Allow only the panel's explicitly added group to read the leaf key.
chgrp -- "$(id -g)" "$stage/admin-web.key"
chmod 0640 -- "$stage/admin-web.key"
chmod 0644 -- "$stage/admin-web.crt"
rm -- "$stage/request.csr" "$stage/server.ext"
mv -T --no-clobber -- "$stage" "$destination"
[[ ! -e "$stage" ]] || { echo 'Целевой каталог уже существует.' >&2; exit 1; }
echo 'Сертификат панели проверен для localhost и 127.0.0.1.'
