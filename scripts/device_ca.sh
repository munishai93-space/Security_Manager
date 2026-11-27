#!/usr/bin/env bash
# Run on YOUR OWN computer (never on the server). Keep CA_DIR outside the repo.
#   scripts/device_ca.sh init  <CA_DIR>
#   scripts/device_ca.sh sign  <CA_DIR> <request.csr> <out.cer> [days]
set -euo pipefail
cmd="${1:-}"; dir="${2:-}"
[ -n "$cmd" ] && [ -n "$dir" ] || { sed -n '2,5p' "$0"; exit 2; }
# Passphrase is read once from the terminal (or stdin) and handed to openssl via a
# process-local variable only; it is never written to disk or shown.
read -rsp "CA key passphrase: " SM_CA_PASS; echo >&2
export SM_CA_PASS
trap 'unset SM_CA_PASS' EXIT
case "$cmd" in
  init)
    mkdir -p "$dir" && chmod 700 "$dir"
    # CA key is protected with a passphrase you type; ECDSA P-256 via OpenSSL.
    openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -v2 aes-256-cbc -passout env:SM_CA_PASS -out "$dir/ca.key"
    chmod 600 "$dir/ca.key"
    openssl req -new -x509 -key "$dir/ca.key" -passin env:SM_CA_PASS -sha256 -days 1825 \
      -subj "/CN=Security Manager Device CA" \
      -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$dir/ca.crt"
    echo "CA created. Copy ONLY $dir/ca.crt to the server."
    ;;
  sign)
    csr="${3:?csr}"; out="${4:?out}"; days="${5:-365}"
    ext="$(mktemp)"; trap 'rm -f "$ext"; unset SM_CA_PASS' EXIT
    printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' > "$ext"
    openssl x509 -req -in "$csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -passin env:SM_CA_PASS -CAcreateserial \
      -days "$days" -sha256 -extfile "$ext" -out "$out"
    echo "SHA-256 fingerprint: $(openssl x509 -in "$out" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')"
    ;;
  *) exit 2 ;;
esac
