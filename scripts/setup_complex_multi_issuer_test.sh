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
# Setup complex multi-issuer test environment
# Creates:
# - Root CA 1 -> Sub-CA 1.1 -> Sub-CA 1.2 (two sub-CAs in depth)
# - Root CA 2 -> Sub-CA 2.1 (one sub-CA)
# - Multiple end-user certificates for each chain
# - OCSP responder certificates for each issuer
# - CRLs for each issuer
# - Revokes one end-user certificate
#

set -e

BASE_DIR="${1:-complex_test_certs}"
ISSUERS_DIR="${2:-complex_test_issuers}"

echo "=========================================="
echo "Setting up Complex Multi-Issuer Test Environment"
echo "=========================================="
echo "Base certificate directory: $BASE_DIR"
echo "Issuers directory: $ISSUERS_DIR"
echo ""
echo "Certificate hierarchy:"
echo "  Root CA 1 -> Sub-CA 1.1 -> Sub-CA 1.2"
echo "  Root CA 2 -> Sub-CA 2.1"
echo ""

# Create directories
mkdir -p "$BASE_DIR"
mkdir -p "$ISSUERS_DIR"

# Define curves
ROOT_CA_CURVE="secp384r1"
SUB_CA_CURVE="secp384r1"
OCSP_CURVE="secp384r1"
USER_CURVE="secp384r1"

# ============================================
# Generate Root CA 1
# ============================================
echo "=========================================="
echo "Generating Root CA 1"
echo "=========================================="
echo "1. Generating Root CA 1 private key..."
openssl ecparam -genkey -name "$ROOT_CA_CURVE" -out "$BASE_DIR/root_ca1_key.pem"

echo "2. Generating Root CA 1 certificate..."
openssl req -new -x509 -key "$BASE_DIR/root_ca1_key.pem" -out "$BASE_DIR/root_ca1_cert.pem" \
    -days 3650 -subj "/CN=Test Root CA 1/O=Test Organization/C=US" \
    -extensions v3_ca -config <(
cat <<EOF
[req]
distinguished_name = req_distinguished_name
[req_distinguished_name]
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer:always
EOF
)

# ============================================
# Generate Sub-CA 1.1 (issued by Root CA 1)
# ============================================
echo ""
echo "=========================================="
echo "Generating Sub-CA 1.1 (issued by Root CA 1)"
echo "=========================================="
echo "3. Generating Sub-CA 1.1 private key..."
openssl ecparam -genkey -name "$SUB_CA_CURVE" -out "$BASE_DIR/sub_ca1_1_key.pem"

echo "4. Generating Sub-CA 1.1 certificate request..."
openssl req -new -key "$BASE_DIR/sub_ca1_1_key.pem" -out "$BASE_DIR/sub_ca1_1_req.pem" \
    -subj "/CN=Test Sub-CA 1.1/O=Test Organization/C=US"

echo "5. Signing Sub-CA 1.1 certificate with Root CA 1..."
openssl x509 -req -in "$BASE_DIR/sub_ca1_1_req.pem" -CA "$BASE_DIR/root_ca1_cert.pem" \
    -CAkey "$BASE_DIR/root_ca1_key.pem" -CAcreateserial \
    -out "$BASE_DIR/sub_ca1_1_cert.pem" -days 3650 \
    -extensions v3_subca -extfile <(
cat <<EOF
[v3_subca]
basicConstraints = critical,CA:TRUE,pathlen:1
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer:always
EOF
)

# ============================================
# Generate Sub-CA 1.2 (issued by Sub-CA 1.1)
# ============================================
echo ""
echo "=========================================="
echo "Generating Sub-CA 1.2 (issued by Sub-CA 1.1)"
echo "=========================================="
echo "6. Generating Sub-CA 1.2 private key..."
openssl ecparam -genkey -name "$SUB_CA_CURVE" -out "$BASE_DIR/sub_ca1_2_key.pem"

echo "7. Generating Sub-CA 1.2 certificate request..."
openssl req -new -key "$BASE_DIR/sub_ca1_2_key.pem" -out "$BASE_DIR/sub_ca1_2_req.pem" \
    -subj "/CN=Test Sub-CA 1.2/O=Test Organization/C=US"

echo "8. Signing Sub-CA 1.2 certificate with Sub-CA 1.1..."
openssl x509 -req -in "$BASE_DIR/sub_ca1_2_req.pem" -CA "$BASE_DIR/sub_ca1_1_cert.pem" \
    -CAkey "$BASE_DIR/sub_ca1_1_key.pem" -CAcreateserial \
    -out "$BASE_DIR/sub_ca1_2_cert.pem" -days 3650 \
    -extensions v3_subca -extfile <(
cat <<EOF
[v3_subca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer:always
EOF
)

# ============================================
# Generate Root CA 2
# ============================================
echo ""
echo "=========================================="
echo "Generating Root CA 2"
echo "=========================================="
echo "9. Generating Root CA 2 private key..."
openssl ecparam -genkey -name "$ROOT_CA_CURVE" -out "$BASE_DIR/root_ca2_key.pem"

echo "10. Generating Root CA 2 certificate..."
openssl req -new -x509 -key "$BASE_DIR/root_ca2_key.pem" -out "$BASE_DIR/root_ca2_cert.pem" \
    -days 3650 -subj "/CN=Test Root CA 2/O=Test Organization/C=US" \
    -extensions v3_ca -config <(
cat <<EOF
[req]
distinguished_name = req_distinguished_name
[req_distinguished_name]
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer:always
EOF
)

# ============================================
# Generate Sub-CA 2.1 (issued by Root CA 2)
# ============================================
echo ""
echo "=========================================="
echo "Generating Sub-CA 2.1 (issued by Root CA 2)"
echo "=========================================="
echo "11. Generating Sub-CA 2.1 private key..."
openssl ecparam -genkey -name "$SUB_CA_CURVE" -out "$BASE_DIR/sub_ca2_1_key.pem"

echo "12. Generating Sub-CA 2.1 certificate request..."
openssl req -new -key "$BASE_DIR/sub_ca2_1_key.pem" -out "$BASE_DIR/sub_ca2_1_req.pem" \
    -subj "/CN=Test Sub-CA 2.1/O=Test Organization/C=US"

echo "13. Signing Sub-CA 2.1 certificate with Root CA 2..."
openssl x509 -req -in "$BASE_DIR/sub_ca2_1_req.pem" -CA "$BASE_DIR/root_ca2_cert.pem" \
    -CAkey "$BASE_DIR/root_ca2_key.pem" -CAcreateserial \
    -out "$BASE_DIR/sub_ca2_1_cert.pem" -days 3650 \
    -extensions v3_subca -extfile <(
cat <<EOF
[v3_subca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer:always
EOF
)

# ============================================
# Generate End-User Certificates
# ============================================
echo ""
echo "=========================================="
echo "Generating End-User Certificates"
echo "=========================================="

# Chain 1: Root CA 1 -> Sub-CA 1.1 -> Sub-CA 1.2
# Generate 3 end-user certificates issued by Sub-CA 1.2
for i in 1 2 3; do
    echo "14.$i. Generating user1_${i} certificate (issued by Sub-CA 1.2)..."
    openssl ecparam -genkey -name "$USER_CURVE" -out "$BASE_DIR/user1_${i}_key.pem"
    openssl req -new -key "$BASE_DIR/user1_${i}_key.pem" -out "$BASE_DIR/user1_${i}_req.pem" \
        -subj "/CN=User 1.$i/OU=Chain 1/O=Test Organization/C=US"
    openssl x509 -req -in "$BASE_DIR/user1_${i}_req.pem" -CA "$BASE_DIR/sub_ca1_2_cert.pem" \
        -CAkey "$BASE_DIR/sub_ca1_2_key.pem" -CAcreateserial \
        -out "$BASE_DIR/user1_${i}_cert.pem" -days 365 \
        -extensions v3_user -extfile <(
cat <<EOF
[v3_user]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth,clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer:always
EOF
)
done

# Chain 2: Root CA 2 -> Sub-CA 2.1
# Generate 3 end-user certificates issued by Sub-CA 2.1
for i in 1 2 3; do
    echo "15.$i. Generating user2_${i} certificate (issued by Sub-CA 2.1)..."
    openssl ecparam -genkey -name "$USER_CURVE" -out "$BASE_DIR/user2_${i}_key.pem"
    openssl req -new -key "$BASE_DIR/user2_${i}_key.pem" -out "$BASE_DIR/user2_${i}_req.pem" \
        -subj "/CN=User 2.$i/OU=Chain 2/O=Test Organization/C=US"
    openssl x509 -req -in "$BASE_DIR/user2_${i}_req.pem" -CA "$BASE_DIR/sub_ca2_1_cert.pem" \
        -CAkey "$BASE_DIR/sub_ca2_1_key.pem" -CAcreateserial \
        -out "$BASE_DIR/user2_${i}_cert.pem" -days 365 \
        -extensions v3_user -extfile <(
cat <<EOF
[v3_user]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth,clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer:always
EOF
)
done

# ============================================
# Setup Multi-Issuer Directory Structure
# ============================================
echo ""
echo "=========================================="
echo "Setting up Multi-Issuer Directory Structure"
echo "=========================================="

# Function to create OCSP responder and CRL for an issuer
setup_issuer() {
    local ISSUER_NAME="$1"
    local ISSUER_CERT="$2"
    local ISSUER_KEY="$3"
    local CHAIN_FILE="$4"
    local ISSUER_DIR="$ISSUERS_DIR/$ISSUER_NAME"
    
    echo "Setting up issuer: $ISSUER_NAME"
    mkdir -p "$ISSUER_DIR"
    
    # Generate OCSP responder certificate
    echo "  Generating OCSP responder for $ISSUER_NAME..."
    openssl ecparam -genkey -name "$OCSP_CURVE" -out "$ISSUER_DIR/ocsp_responder_key.pem"
    openssl req -new -key "$ISSUER_DIR/ocsp_responder_key.pem" -out "$ISSUER_DIR/ocsp_responder_req.pem" \
        -subj "/CN=${ISSUER_NAME} OCSP Responder/O=Test Organization/C=US"
    
    openssl x509 -req -in "$ISSUER_DIR/ocsp_responder_req.pem" -CA "$ISSUER_CERT" \
        -CAkey "$ISSUER_KEY" -CAcreateserial \
        -out "$ISSUER_DIR/ocsp_responder_cert.pem" -days 3650 \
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
    
    # Create chain file
    cp "$CHAIN_FILE" "$ISSUER_DIR/ocsp_chain.pem"
    
    # Generate CRL (empty for now, will be updated after revocation)
    echo "  Generating CRL for $ISSUER_NAME..."
    python3 << PYEOF
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
from datetime import datetime, timedelta

with open('$ISSUER_CERT', 'rb') as f:
    issuer_cert = x509.load_pem_x509_certificate(f.read(), default_backend())

with open('$ISSUER_KEY', 'rb') as f:
    issuer_key = serialization.load_pem_private_key(f.read(), password=None, backend=default_backend())

builder = x509.CertificateRevocationListBuilder()
builder = builder.issuer_name(issuer_cert.subject)
builder = builder.last_update(datetime.utcnow())
builder = builder.next_update(datetime.utcnow() + timedelta(days=1))

crl = builder.sign(issuer_key, hashes.SHA256(), default_backend())

with open('$ISSUER_DIR/crl.pem', 'wb') as f:
    f.write(crl.public_bytes(serialization.Encoding.PEM))
PYEOF
}

# Setup Root CA 1 issuer
setup_issuer "root-ca1" "$BASE_DIR/root_ca1_cert.pem" "$BASE_DIR/root_ca1_key.pem" "$BASE_DIR/root_ca1_cert.pem"

# Setup Sub-CA 1.1 issuer
cat "$BASE_DIR/sub_ca1_1_cert.pem" "$BASE_DIR/root_ca1_cert.pem" > "$BASE_DIR/chain_sub_ca1_1.pem"
setup_issuer "sub-ca1-1" "$BASE_DIR/sub_ca1_1_cert.pem" "$BASE_DIR/sub_ca1_1_key.pem" "$BASE_DIR/chain_sub_ca1_1.pem"

# Setup Sub-CA 1.2 issuer
cat "$BASE_DIR/sub_ca1_2_cert.pem" "$BASE_DIR/sub_ca1_1_cert.pem" "$BASE_DIR/root_ca1_cert.pem" > "$BASE_DIR/chain_sub_ca1_2.pem"
setup_issuer "sub-ca1-2" "$BASE_DIR/sub_ca1_2_cert.pem" "$BASE_DIR/sub_ca1_2_key.pem" "$BASE_DIR/chain_sub_ca1_2.pem"

# Setup Root CA 2 issuer
setup_issuer "root-ca2" "$BASE_DIR/root_ca2_cert.pem" "$BASE_DIR/root_ca2_key.pem" "$BASE_DIR/root_ca2_cert.pem"

# Setup Sub-CA 2.1 issuer
cat "$BASE_DIR/sub_ca2_1_cert.pem" "$BASE_DIR/root_ca2_cert.pem" > "$BASE_DIR/chain_sub_ca2_1.pem"
setup_issuer "sub-ca2-1" "$BASE_DIR/sub_ca2_1_cert.pem" "$BASE_DIR/sub_ca2_1_key.pem" "$BASE_DIR/chain_sub_ca2_1.pem"

# ============================================
# Revoke one end-user certificate (user1_2)
# ============================================
echo ""
echo "=========================================="
echo "Revoking user1_2 certificate"
echo "=========================================="
echo "Revoking user1_2 certificate (issued by Sub-CA 1.2)..."

# Get serial number of user1_2 certificate
USER1_2_SERIAL=$(openssl x509 -in "$BASE_DIR/user1_2_cert.pem" -noout -serial | cut -d= -f2)

# Update CRL for Sub-CA 1.2 to include revoked certificate
python3 << PYEOF
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
from datetime import datetime, timedelta
import binascii

# Load issuer certificate and key
with open('$BASE_DIR/sub_ca1_2_cert.pem', 'rb') as f:
    issuer_cert = x509.load_pem_x509_certificate(f.read(), default_backend())

with open('$BASE_DIR/sub_ca1_2_key.pem', 'rb') as f:
    issuer_key = serialization.load_pem_private_key(f.read(), password=None, backend=default_backend())

# Load user1_2 certificate to get serial number
with open('$BASE_DIR/user1_2_cert.pem', 'rb') as f:
    user_cert = x509.load_pem_x509_certificate(f.read(), default_backend())

# Load existing CRL or create new one
crl_file = '$ISSUERS_DIR/sub-ca1-2/crl.pem'
try:
    with open(crl_file, 'rb') as f:
        crl = x509.load_pem_x509_crl(f.read(), default_backend())
        revoked_certs = list(crl)
except:
    revoked_certs = []

# Add user1_2 to revoked list
revoked_certs.append(x509.RevokedCertificateBuilder()
    .serial_number(user_cert.serial_number)
    .revocation_date(datetime.utcnow())
    .build(default_backend()))

# Build new CRL
builder = x509.CertificateRevocationListBuilder()
builder = builder.issuer_name(issuer_cert.subject)
builder = builder.last_update(datetime.utcnow())
builder = builder.next_update(datetime.utcnow() + timedelta(days=1))

for revoked in revoked_certs:
    builder = builder.add_revoked_certificate(revoked)

crl = builder.sign(issuer_key, hashes.SHA256(), default_backend())

with open(crl_file, 'wb') as f:
    f.write(crl.public_bytes(serialization.Encoding.PEM))

print(f"Certificate with serial {user_cert.serial_number} revoked successfully")
PYEOF

echo ""
echo "=========================================="
echo "Complex Multi-Issuer Test Environment Ready"
echo "=========================================="
echo "Base directory: $BASE_DIR"
echo "Issuers directory: $ISSUERS_DIR"
echo ""
echo "Issuers configured:"
echo "  - root-ca1"
echo "  - sub-ca1-1"
echo "  - sub-ca1-2"
echo "  - root-ca2"
echo "  - sub-ca2-1"
echo ""
echo "End-user certificates:"
echo "  Chain 1 (Root CA 1 -> Sub-CA 1.1 -> Sub-CA 1.2):"
echo "    - user1_1_cert.pem (valid)"
echo "    - user1_2_cert.pem (REVOKED)"
echo "    - user1_3_cert.pem (valid)"
echo "  Chain 2 (Root CA 2 -> Sub-CA 2.1):"
echo "    - user2_1_cert.pem (valid)"
echo "    - user2_2_cert.pem (valid)"
echo "    - user2_3_cert.pem (valid)"
echo ""
echo "To run the server:"
echo "  mpirun -np 2 ./build/ocsp_mpi_server --issuers-dir $ISSUERS_DIR 8080 384"

