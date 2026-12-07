#!/usr/bin/env bash
#
# pki_init.sh — build the two-generation mTLS PKI for the rotation lab.
#
# Generation v1 ("old"): CA-old signs server-old and every client's *-v1 cert.
# Generation v2 ("new"): CA-new signs server-new and every client's *-v2 cert.
#
# The same client identity (CN=lab-client-cNN) holds one cert per generation,
# which is exactly the state during a certificate rotation.
#
# Usage: pki_init.sh <state-dir>
#   creates <state-dir>/pki/... and <state-dir>/pki/manifest.json (via python3 -I)
#
# Standard library + openssl only. Safe to re-run: it wipes <state-dir>/pki first.
set -euo pipefail

STATE_DIR="${1:?usage: pki_init.sh <state-dir>}"
PKI="$STATE_DIR/pki"
rm -rf "$PKI"
mkdir -p "$PKI"/{ca-old,ca-new,server/old,server/new,trust,clients}

OPENSSL="${OPENSSL:-openssl}"
DAYS_CA=3650
DAYS_LEAF=825

# ---- helper: write an openssl extension config ---------------------------
write_leaf_ext() { # $1 = path  $2 = SAN list
  local path="$1" san="$2"
  cat >"$path" <<EOF
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth, serverAuth
subjectAltName = $san
EOF
}

write_server_ext() {
  local path="$1"
  cat >"$path" <<'EOF'
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = DNS:mtls-lab-target.local,DNS:localhost,IP:127.0.0.1
EOF
}

# ---- CAs ------------------------------------------------------------------
gen_ca() { # $1=dir $2=cn $3=serial-dec
  local dir="$1" cn="$2" serial="$3"
  "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
      -out "$dir/ca.key.pem" 2>/dev/null
  chmod 600 "$dir/ca.key.pem"
  "$OPENSSL" req -x509 -new -key "$dir/ca.key.pem" -sha256 \
      -days "$DAYS_CA" -set_serial "$serial" \
      -subj "/C=CN/O=mtls-rotation-lab/OU=trust-anchor/CN=$cn" \
      -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -out "$dir/ca.crt.pem"
}

gen_ca "$PKI/ca-old" "Lab Rotation Old CA (v1)" "110001"
gen_ca "$PKI/ca-new" "Lab Rotation New CA (v2)" "220001"

# ---- server certificates --------------------------------------------------
gen_server() { # $1=gen-dir $2=ca-dir $3=serial $4=ou-generation
  local dir="$1" ca="$2" serial="$3" gen="$4"
  "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
      -out "$dir/server.key.pem" 2>/dev/null
  "$OPENSSL" req -new -key "$dir/server.key.pem" \
      -subj "/C=CN/O=mtls-rotation-lab/OU=generation=$gen/CN=mtls-lab-target.local" \
      -out "$dir/server.csr.pem"
  write_server_ext "$dir/server.ext.cnf"
  "$OPENSSL" x509 -req -in "$dir/server.csr.pem" \
      -CA "$ca/ca.crt.pem" -CAkey "$ca/ca.key.pem" \
      -set_serial "$serial" -days "$DAYS_LEAF" -sha256 \
      -extfile "$dir/server.ext.cnf" \
      -out "$dir/server.crt.pem"
}

gen_server "$PKI/server/old" "$PKI/ca-old" "110101" "v1"
gen_server "$PKI/server/new" "$PKI/ca-new" "220101" "v2"

# A deliberately different key, paired with the NEW server cert: used to inject
# a cert/key-mismatch reload failure.
"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out "$PKI/server/new/server-badkey.key.pem" 2>/dev/null
chmod 600 "$PKI/server/new/server-badkey.key.pem"

# ---- client certificates: 8 identities x 2 generations --------------------
CLIENT_IDS=(c01 c02 c03 c04 c05 c06 c07 c08)
declare -A CLIENT_GROUP
CLIENT_GROUP[c01]=g-canary; CLIENT_GROUP[c02]=g-canary
CLIENT_GROUP[c03]=g-core;   CLIENT_GROUP[c04]=g-core
CLIENT_GROUP[c05]=g-core;   CLIENT_GROUP[c06]=g-core
CLIENT_GROUP[c07]=g-late;   CLIENT_GROUP[c08]=g-late

for id in "${CLIENT_IDS[@]}"; do
  n="${id#c}"            # 01 .. 08
  for gen in old new; do
    if [ "$gen" = old ]; then ca="$PKI/ca-old"; serial="1102${n}"; tag="v1"; else ca="$PKI/ca-new"; serial="2202${n}"; tag="v2"; fi
    dir="$PKI/clients/$id/$gen"
    mkdir -p "$dir"
    "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
        -out "$dir/client.key.pem" 2>/dev/null
    chmod 600 "$dir/client.key.pem"
    "$OPENSSL" req -new -key "$dir/client.key.pem" \
        -subj "/C=CN/O=mtls-rotation-lab/OU=generation=$tag/group=${CLIENT_GROUP[$id]}/CN=lab-client-$id" \
        -out "$dir/client.csr.pem"
    write_leaf_ext "$dir/client.ext.cnf" "URI:urn:mtls-lab:client:$id,DNS:lab-client-$id"
    "$OPENSSL" x509 -req -in "$dir/client.csr.pem" \
        -CA "$ca/ca.crt.pem" -CAkey "$ca/ca.key.pem" \
        -set_serial "$serial" -days "$DAYS_LEAF" -sha256 \
        -extfile "$dir/client.ext.cnf" \
        -out "$dir/client.crt.pem"
  done
done

# ---- trust bundles --------------------------------------------------------
# Server-side trust of client CAs:
cp "$PKI/ca-old/ca.crt.pem" "$PKI/trust/server-client-old.pem"
cat "$PKI/ca-old/ca.crt.pem" "$PKI/ca-new/ca.crt.pem" > "$PKI/trust/server-client-dual.pem"
cp "$PKI/ca-new/ca.crt.pem" "$PKI/trust/server-client-new.pem"
# Client-side trust of server CAs (same anchors in this two-generation PKI):
cp "$PKI/ca-old/ca.crt.pem" "$PKI/trust/client-server-old.pem"
cat "$PKI/ca-old/ca.crt.pem" "$PKI/ca-new/ca.crt.pem" > "$PKI/trust/client-server-dual.pem"
cp "$PKI/ca-new/ca.crt.pem" "$PKI/trust/client-server-new.pem"

# ---- frozen stale recovery snapshots for the late cohort ------------------
# c07 crashed after the v1 rollout with ONLY old trust (missed every push).
mkdir -p "$STATE_DIR/recovery/c07-full-stale"
cp "$PKI/clients/c07/old/client.crt.pem" "$STATE_DIR/recovery/c07-full-stale/cert.pem"
cp "$PKI/clients/c07/old/client.key.pem" "$STATE_DIR/recovery/c07-full-stale/key.pem"
cp "$PKI/trust/client-server-old.pem"     "$STATE_DIR/recovery/c07-full-stale/trust.pem"
# c08 crashed AFTER receiving the dual trust expansion but BEFORE its cert swap:
mkdir -p "$STATE_DIR/recovery/c08-trust-expanded"
cp "$PKI/clients/c08/old/client.crt.pem" "$STATE_DIR/recovery/c08-trust-expanded/cert.pem"
cp "$PKI/clients/c08/old/client.key.pem" "$STATE_DIR/recovery/c08-trust-expanded/key.pem"
cp "$PKI/trust/client-server-dual.pem"   "$STATE_DIR/recovery/c08-trust-expanded/trust.pem"

# ---- per-node managed material directories (start at v1 / old trust) -----
for id in "${CLIENT_IDS[@]}"; do
  nd="$STATE_DIR/nodes/$id"
  mkdir -p "$nd"
  cp "$PKI/clients/$id/old/client.crt.pem" "$nd/cert.pem"
  cp "$PKI/clients/$id/old/client.key.pem" "$nd/key.pem"
  cp "$PKI/trust/client-server-old.pem"     "$nd/trust.pem"
  chmod 600 "$nd/key.pem"
done

# ---- manifest (serial -> identity / generation / paths) -------------------
python3 -I "$(dirname "$0")/pki_manifest.py" "$PKI" > "$PKI/manifest.json"

echo "PKI initialized under $PKI"
echo "  CAs:        ca-old (110001), ca-new (220001)"
echo "  Server:     old=110101, new=220101 (+ mismatched bad key)"
echo "  Clients:    c01..c08, each old=1102NN / new=2202NN"
echo "  Trust:      trust/{server-client,client-server}-{old,dual,new}.pem"
