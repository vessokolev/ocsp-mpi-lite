#!/bin/bash
#
# ocsp-mpi-lite - RFC 6960 Compliant OCSP Server
# 
# Copyright (c) 2018-2025 Veselin Kolev
# 
# Author: Veselin Kolev
#   <v.kolev@discoverer.bg>
#   <vlk@lcpe.uni-sofia.bg>
#   <kolev@usc.edu>
# 
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
# 
#     http://www.apache.org/licenses/LICENSE-2.0
# 
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# Setup multi-issuer test environment
# Creates directory structure with Root CA and Sub-CA issuers
#

set -e

BASE_DIR="${1:-ocsp_certs_384}"
ISSUERS_DIR="${2:-test_issuers}"

echo "=========================================="
echo "Setting up Multi-Issuer Test Environment"
echo "=========================================="
echo "Base certificate directory: $BASE_DIR"
echo "Issuers directory: $ISSUERS_DIR"
echo ""

# Check if base directory exists
if [ ! -d "$BASE_DIR" ]; then
    echo "Error: Base certificate directory not found: $BASE_DIR"
    echo "Please generate certificates first using: ./scripts/generate_test_certs.sh $BASE_DIR"
    exit 1
fi

# Create issuers directory
mkdir -p "$ISSUERS_DIR"

# ============================================
# Setup Root CA issuer
# ============================================
echo "Setting up Root CA issuer..."

ROOT_CA_DIR="$ISSUERS_DIR/root-ca"
mkdir -p "$ROOT_CA_DIR"

# For Root CA, we need:
# - OCSP responder key and cert (signed by Root CA itself)
# - Chain: Root CA cert (self-signed)
# - CRL: Root CA's CRL

# Generate Root CA OCSP responder key and cert
echo "  Generating Root CA OCSP responder..."
openssl ecparam -genkey -name secp384r1 -out "$ROOT_CA_DIR/ocsp_responder_key.pem"
openssl req -new -key "$ROOT_CA_DIR/ocsp_responder_key.pem" -out "$ROOT_CA_DIR/ocsp_responder_req.pem" \
    -subj "/CN=Root CA OCSP Responder/O=Test Organization/C=US"

# Sign OCSP responder cert with Root CA
openssl x509 -req -in "$ROOT_CA_DIR/ocsp_responder_req.pem" -CA "$BASE_DIR/root_ca_cert.pem" \
    -CAkey "$BASE_DIR/root_ca_key.pem" -CAcreateserial \
    -out "$ROOT_CA_DIR/ocsp_responder_cert.pem" -days 3650 \
    -extensions v3_ocsp -extfile <(
cat <<EOF
[v3_ocsp]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,OCSPSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer:always
EOF
)

# Create chain: Root CA cert (self-signed, so chain is just the Root CA)
cp "$BASE_DIR/root_ca_cert.pem" "$ROOT_CA_DIR/ocsp_chain.pem"

# Create Root CA CRL (issued by Root CA itself)
# This CRL contains certificates issued by Root CA (like Sub-CA certificate)
echo "  Generating Root CA CRL (issued by Root CA)..."
openssl ca -gencrl -keyfile "$BASE_DIR/root_ca_key.pem" \
    -cert "$BASE_DIR/root_ca_cert.pem" \
    -out "$ROOT_CA_DIR/crl.pem" -config <(
cat <<EOF
[ca]
default_ca = CA_default
[CA_default]
dir = $BASE_DIR
database = $BASE_DIR/index.txt
serial = $BASE_DIR/serial
new_certs_dir = $BASE_DIR/newcerts
certificate = $BASE_DIR/root_ca_cert.pem
private_key = $BASE_DIR/root_ca_key.pem
default_days = 365
default_md = sha256
policy = policy_match
[policy_match]
countryName = optional
stateOrProvinceName = optional
organizationName = optional
organizationalUnitName = optional
commonName = supplied
emailAddress = optional
EOF
) 2>/dev/null || {
    # Fallback: create minimal CRL using openssl crl command
    echo "  Creating minimal Root CA CRL..."
    openssl crl -in "$BASE_DIR/crl.pem" -out "$ROOT_CA_DIR/crl.pem" 2>/dev/null || \
    openssl ca -gencrl -keyfile "$BASE_DIR/root_ca_key.pem" \
        -cert "$BASE_DIR/root_ca_cert.pem" \
        -out "$ROOT_CA_DIR/crl.pem" 2>&1 | head -5
}

echo "  Root CA issuer setup complete"

# ============================================
# Setup Sub-CA issuer
# ============================================
echo "Setting up Sub-CA issuer..."

SUB_CA_DIR="$ISSUERS_DIR/sub-ca"
mkdir -p "$SUB_CA_DIR"

# For Sub-CA, we need:
# - OCSP responder key and cert (signed by Sub-CA)
# - Chain: Sub-CA cert, Root CA cert
# - CRL: Sub-CA's CRL

# Generate Sub-CA OCSP responder key and cert
echo "  Generating Sub-CA OCSP responder..."
openssl ecparam -genkey -name secp384r1 -out "$SUB_CA_DIR/ocsp_responder_key.pem"
openssl req -new -key "$SUB_CA_DIR/ocsp_responder_key.pem" -out "$SUB_CA_DIR/ocsp_responder_req.pem" \
    -subj "/CN=Sub-CA OCSP Responder/O=Test Organization/C=US"

# Sign OCSP responder cert with Sub-CA
openssl x509 -req -in "$SUB_CA_DIR/ocsp_responder_req.pem" -CA "$BASE_DIR/sub_ca_cert.pem" \
    -CAkey "$BASE_DIR/sub_ca_key.pem" -CAcreateserial \
    -out "$SUB_CA_DIR/ocsp_responder_cert.pem" -days 3650 \
    -extensions v3_ocsp -extfile <(
cat <<EOF
[v3_ocsp]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,OCSPSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer:always
EOF
)

# Create chain: Sub-CA cert, then Root CA cert
cat "$BASE_DIR/sub_ca_cert.pem" "$BASE_DIR/root_ca_cert.pem" > "$SUB_CA_DIR/ocsp_chain.pem"

# Create Sub-CA CRL (issued by Sub-CA itself)
# This CRL contains certificates issued by Sub-CA (like end-user certificates)
echo "  Generating Sub-CA CRL (issued by Sub-CA)..."
openssl ca -gencrl -keyfile "$BASE_DIR/sub_ca_key.pem" \
    -cert "$BASE_DIR/sub_ca_cert.pem" \
    -out "$SUB_CA_DIR/crl.pem" -config <(
cat <<EOF
[ca]
default_ca = CA_default
[CA_default]
dir = $BASE_DIR
database = $BASE_DIR/index.txt
serial = $BASE_DIR/serial
new_certs_dir = $BASE_DIR/newcerts
certificate = $BASE_DIR/sub_ca_cert.pem
private_key = $BASE_DIR/sub_ca_key.pem
default_days = 365
default_md = sha256
policy = policy_match
[policy_match]
countryName = optional
stateOrProvinceName = optional
organizationName = optional
organizationalUnitName = optional
commonName = supplied
emailAddress = optional
EOF
) 2>/dev/null || {
    # Fallback: try to use existing CRL or create minimal one
    if [ -f "$BASE_DIR/crl.pem" ]; then
        # Check if existing CRL is issued by Sub-CA
        CRL_ISSUER=$(openssl crl -in "$BASE_DIR/crl.pem" -noout -issuer 2>/dev/null | grep -i "Sub CA")
        if [ -n "$CRL_ISSUER" ]; then
            cp "$BASE_DIR/crl.pem" "$SUB_CA_DIR/crl.pem"
        else
            # Generate new CRL for Sub-CA
            openssl ca -gencrl -keyfile "$BASE_DIR/sub_ca_key.pem" \
                -cert "$BASE_DIR/sub_ca_cert.pem" \
                -out "$SUB_CA_DIR/crl.pem" 2>&1 | head -5
        fi
    else
        openssl ca -gencrl -keyfile "$BASE_DIR/sub_ca_key.pem" \
            -cert "$BASE_DIR/sub_ca_cert.pem" \
            -out "$SUB_CA_DIR/crl.pem" 2>&1 | head -5
    fi
}

echo "  Sub-CA issuer setup complete"

echo ""
echo "=========================================="
echo "Multi-Issuer Test Environment Ready"
echo "=========================================="
echo "Issuers directory: $ISSUERS_DIR"
echo "  - root-ca/"
echo "  - sub-ca/"
echo ""
echo "To run the server with multiple issuers:"
echo "  mpirun -np 2 ./build/ocsp_mpi_server --issuers-dir $ISSUERS_DIR 8080 384"
echo ""

