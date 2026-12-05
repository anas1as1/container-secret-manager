#!/usr/bin/env bash
set -euo pipefail
umask 077

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
local_dir="$root/local"
pki="$local_dir/pki"

if ! command -v openssl >/dev/null 2>&1; then
    echo 'Ошибка: OpenSSL не найден.' >&2
    exit 1
fi
if ! openssl list -public-key-algorithms | grep -i rsa >/dev/null || \
   ! openssl list -cipher-algorithms | grep -i 'AES-256-CBC' >/dev/null || \
   ! openssl req -help 2>&1 | grep -- '-addext' >/dev/null; then
    echo 'Ошибка: OpenSSL не поддерживает необходимые параметры.' >&2
    exit 1
fi

mkdir -p -- "$local_dir"
if ! mkdir -m 700 -- "$pki"; then
    echo 'Ошибка: local/pki уже существует или недоступна; файлы не изменены.' >&2
    exit 1
fi
echo 'Создание CA. Задайте парольную фразу для закрытого ключа и сохраните её в безопасном месте.'
echo 'При проверке и выпуске сертификата OpenSSL повторно запросит эту фразу.'
trap 'echo "Ошибка: создание CA не завершено. Папка local/pki сохранена для проверки; автоматической перезаписи не будет." >&2' ERR

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
    -aes-256-cbc -out "$pki/ca.key"
chmod 600 -- "$pki/ca.key"
openssl pkey -in "$pki/ca.key" -check -noout
openssl req -new -x509 -sha256 -days 1825 \
    -key "$pki/ca.key" -out "$pki/ca.crt" \
    -subj '/CN=Container Secret Manager Local Root CA' \
    -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -addext 'subjectKeyIdentifier=hash'
chmod 644 -- "$pki/ca.crt"
openssl verify -check_ss_sig -CAfile "$pki/ca.crt" "$pki/ca.crt"
trap - ERR
echo 'Локальный корневой CA создан в local/pki.'
