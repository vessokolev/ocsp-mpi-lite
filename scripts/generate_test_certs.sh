#!/bin/bash
#
# Generate test CA, sub-CA, OCSP responder, and test certificates
# Also generates CRL for revocation testing
#

set -e

CERT_DIR="${1:-ocsp_certs}"

echo "=========================================="
echo "Generating Test Certificates for OCSP Server"
echo "=========================================="
echo "Certificate directory: $CERT_DIR"
echo "Key sizes:"
echo "  Root CA: 521 bits (secp521r1)"
echo "  Sub-CA: 384 bits (secp384r1)"
echo "  OCSP Responder: 384 bits (secp384r1)"
echo "  User certificates: 384 bits (secp384r1)"
echo ""

# Create certificate directory
mkdir -p "$CERT_DIR"

# Define curves for each certificate level
ROOT_CA_CURVE="secp521r1"      # 521 bits
SUB_CA_CURVE="secp384r1"       # 384 bits
OCSP_CURVE="secp384r1"         # 384 bits
USER_CURVE="secp384r1"         # 384 bits

# Generate Root CA private key (521 bits)
echo "1. Generating Root CA private key (521 bits)..."
openssl ecparam -genkey -name "$ROOT_CA_CURVE" -out "$CERT_DIR/root_ca_key.pem"

# Generate Root CA certificate
echo "2. Generating Root CA certificate..."
openssl req -new -x509 -key "$CERT_DIR/root_ca_key.pem" -out "$CERT_DIR/root_ca_cert.pem" \
    -days 3650 -subj "/CN=Test Root CA/O=Test Organization/C=US" \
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

# Generate Sub-CA private key (384 bits)
echo "3. Generating Sub-CA private key (384 bits)..."
openssl ecparam -genkey -name "$SUB_CA_CURVE" -out "$CERT_DIR/sub_ca_key.pem"

# Generate Sub-CA certificate request
echo "4. Generating Sub-CA certificate request..."
openssl req -new -key "$CERT_DIR/sub_ca_key.pem" -out "$CERT_DIR/sub_ca_req.pem" \
    -subj "/CN=Test Sub CA/O=Test Organization/C=US"

# Sign Sub-CA certificate with Root CA
echo "5. Signing Sub-CA certificate..."
openssl x509 -req -in "$CERT_DIR/sub_ca_req.pem" -CA "$CERT_DIR/root_ca_cert.pem" \
    -CAkey "$CERT_DIR/root_ca_key.pem" -CAcreateserial \
    -out "$CERT_DIR/sub_ca_cert.pem" -days 3650 \
    -extensions v3_sub_ca -extfile <(
cat <<EOF
[v3_sub_ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer:always
EOF
)

# Generate OCSP Responder private key (384 bits)
echo "6. Generating OCSP Responder private key (384 bits)..."
openssl ecparam -genkey -name "$OCSP_CURVE" -out "$CERT_DIR/ocsp_responder_key.pem"

# Generate OCSP Responder certificate request
echo "7. Generating OCSP Responder certificate request..."
openssl req -new -key "$CERT_DIR/ocsp_responder_key.pem" -out "$CERT_DIR/ocsp_responder_req.pem" \
    -subj "/CN=OCSP Responder/O=Test Organization/C=US"

# Sign OCSP Responder certificate with Sub-CA
echo "8. Signing OCSP Responder certificate..."
openssl x509 -req -in "$CERT_DIR/ocsp_responder_req.pem" -CA "$CERT_DIR/sub_ca_cert.pem" \
    -CAkey "$CERT_DIR/sub_ca_key.pem" -CAcreateserial \
    -out "$CERT_DIR/ocsp_responder_cert.pem" -days 3650 \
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

# Create certificate chain file (Sub-CA, Root CA)
echo "9. Creating certificate chain file..."
cat "$CERT_DIR/sub_ca_cert.pem" "$CERT_DIR/root_ca_cert.pem" > "$CERT_DIR/ocsp_chain.pem"

# Setup CA database for certificate management
echo "10. Setting up CA database..."
mkdir -p "$CERT_DIR/newcerts"
touch "$CERT_DIR/index.txt"
echo "01" > "$CERT_DIR/serial"
echo "unique_subject = yes" > "$CERT_DIR/index.txt.attr"

# Generate first user certificate (valid, 384 bits)
echo "11. Generating first user certificate (valid, 384 bits)..."
openssl ecparam -genkey -name "$USER_CURVE" -out "$CERT_DIR/user1_key.pem"
openssl req -new -key "$CERT_DIR/user1_key.pem" -out "$CERT_DIR/user1_req.pem" \
    -subj "/CN=User Certificate 1/O=Test Organization/C=US"

# Sign user1 certificate with Sub-CA using openssl ca
openssl ca -batch -in "$CERT_DIR/user1_req.pem" -out "$CERT_DIR/user1_cert.pem" \
    -keyfile "$CERT_DIR/sub_ca_key.pem" -cert "$CERT_DIR/sub_ca_cert.pem" \
    -days 365 -config <(
cat <<EOF
[ca]
default_ca = CA_default
[CA_default]
dir = $CERT_DIR
database = $CERT_DIR/index.txt
serial = $CERT_DIR/serial
new_certs_dir = $CERT_DIR/newcerts
certificate = $CERT_DIR/sub_ca_cert.pem
private_key = $CERT_DIR/sub_ca_key.pem
default_days = 365
default_crl_days = 30
default_md = sha256
preserve = no
policy = policy_match
[policy_match]
countryName = match
stateOrProvinceName = optional
organizationName = match
organizationalUnitName = optional
commonName = supplied
emailAddress = optional
[v3_ee]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth,clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer:always
EOF
) -extensions v3_ee

# Generate second user certificate (valid, 384 bits)
echo "12. Generating second user certificate (valid, 384 bits)..."
openssl ecparam -genkey -name "$USER_CURVE" -out "$CERT_DIR/user2_key.pem"
openssl req -new -key "$CERT_DIR/user2_key.pem" -out "$CERT_DIR/user2_req.pem" \
    -subj "/CN=User Certificate 2/O=Test Organization/C=US"

# Sign user2 certificate with Sub-CA using openssl ca
openssl ca -batch -in "$CERT_DIR/user2_req.pem" -out "$CERT_DIR/user2_cert.pem" \
    -keyfile "$CERT_DIR/sub_ca_key.pem" -cert "$CERT_DIR/sub_ca_cert.pem" \
    -days 365 -config <(
cat <<EOF
[ca]
default_ca = CA_default
[CA_default]
dir = $CERT_DIR
database = $CERT_DIR/index.txt
serial = $CERT_DIR/serial
new_certs_dir = $CERT_DIR/newcerts
certificate = $CERT_DIR/sub_ca_cert.pem
private_key = $CERT_DIR/sub_ca_key.pem
default_days = 365
default_crl_days = 30
default_md = sha256
preserve = no
policy = policy_match
[policy_match]
countryName = match
stateOrProvinceName = optional
organizationName = match
organizationalUnitName = optional
commonName = supplied
emailAddress = optional
[v3_ee]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth,clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer:always
EOF
) -extensions v3_ee

# Generate third user certificate (will be revoked, 384 bits)
echo "13. Generating third user certificate (will be revoked, 384 bits)..."
openssl ecparam -genkey -name "$USER_CURVE" -out "$CERT_DIR/user3_revoked_key.pem"
openssl req -new -key "$CERT_DIR/user3_revoked_key.pem" -out "$CERT_DIR/user3_revoked_req.pem" \
    -subj "/CN=User Certificate 3 Revoked/O=Test Organization/C=US"

# Sign user3 certificate with Sub-CA using openssl ca
openssl ca -batch -in "$CERT_DIR/user3_revoked_req.pem" -out "$CERT_DIR/user3_revoked_cert.pem" \
    -keyfile "$CERT_DIR/sub_ca_key.pem" -cert "$CERT_DIR/sub_ca_cert.pem" \
    -days 365 -config <(
cat <<EOF
[ca]
default_ca = CA_default
[CA_default]
dir = $CERT_DIR
database = $CERT_DIR/index.txt
serial = $CERT_DIR/serial
new_certs_dir = $CERT_DIR/newcerts
certificate = $CERT_DIR/sub_ca_cert.pem
private_key = $CERT_DIR/sub_ca_key.pem
default_days = 365
default_crl_days = 30
default_md = sha256
preserve = no
policy = policy_match
[policy_match]
countryName = match
stateOrProvinceName = optional
organizationName = match
organizationalUnitName = optional
commonName = supplied
emailAddress = optional
[v3_ee]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth,clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer:always
EOF
) -extensions v3_ee

# Revoke the third user certificate
echo "14. Revoking third user certificate..."
openssl ca -revoke "$CERT_DIR/user3_revoked_cert.pem" \
    -keyfile "$CERT_DIR/sub_ca_key.pem" \
    -cert "$CERT_DIR/sub_ca_cert.pem" \
    -config <(
cat <<EOF
[ca]
default_ca = CA_default
[CA_default]
dir = $CERT_DIR
database = $CERT_DIR/index.txt
serial = $CERT_DIR/serial
new_certs_dir = $CERT_DIR/newcerts
certificate = $CERT_DIR/sub_ca_cert.pem
private_key = $CERT_DIR/sub_ca_key.pem
default_days = 365
default_crl_days = 30
default_md = sha256
preserve = no
policy = policy_match
[policy_match]
countryName = match
stateOrProvinceName = optional
organizationName = match
organizationalUnitName = optional
commonName = supplied
emailAddress = optional
[crl_ext]
authorityKeyIdentifier=keyid:always
EOF
)

# Generate CRL with revoked certificate
echo "15. Generating CRL with revoked certificate..."
openssl ca -gencrl -keyfile "$CERT_DIR/sub_ca_key.pem" \
    -cert "$CERT_DIR/sub_ca_cert.pem" \
    -out "$CERT_DIR/crl.pem" \
    -config <(
cat <<EOF
[ca]
default_ca = CA_default
[CA_default]
dir = $CERT_DIR
database = $CERT_DIR/index.txt
serial = $CERT_DIR/serial
new_certs_dir = $CERT_DIR/newcerts
certificate = $CERT_DIR/sub_ca_cert.pem
private_key = $CERT_DIR/sub_ca_key.pem
default_days = 365
default_crl_days = 30
default_md = sha256
preserve = no
policy = policy_match
[policy_match]
countryName = match
stateOrProvinceName = optional
organizationName = match
organizationalUnitName = optional
commonName = supplied
emailAddress = optional
[crl_ext]
authorityKeyIdentifier=keyid:always
EOF
) -crldays 30

# Clean up temporary files
rm -f "$CERT_DIR/sub_ca_req.pem" "$CERT_DIR/ocsp_responder_req.pem" \
      "$CERT_DIR/user1_req.pem" "$CERT_DIR/user2_req.pem" "$CERT_DIR/user3_revoked_req.pem" \
      "$CERT_DIR/index.txt.old" "$CERT_DIR/serial.old"

echo ""
echo "=========================================="
echo "Certificate generation complete!"
echo "=========================================="
echo ""
echo "Generated files:"
echo "  Root CA:"
echo "    - $CERT_DIR/root_ca_key.pem"
echo "    - $CERT_DIR/root_ca_cert.pem"
echo "  Sub-CA:"
echo "    - $CERT_DIR/sub_ca_key.pem"
echo "    - $CERT_DIR/sub_ca_cert.pem"
echo "  OCSP Responder:"
echo "    - $CERT_DIR/ocsp_responder_key.pem"
echo "    - $CERT_DIR/ocsp_responder_cert.pem"
echo "  Certificate Chain:"
echo "    - $CERT_DIR/ocsp_chain.pem"
echo "  User Certificates:"
echo "    - $CERT_DIR/user1_cert.pem (valid)"
echo "    - $CERT_DIR/user2_cert.pem (valid)"
echo "    - $CERT_DIR/user3_revoked_cert.pem (revoked)"
echo "  CRL:"
echo "    - $CERT_DIR/crl.pem"
echo ""
echo "Certificate serial numbers:"
openssl x509 -in "$CERT_DIR/user1_cert.pem" -noout -serial | sed 's/^/  User1: /'
openssl x509 -in "$CERT_DIR/user2_cert.pem" -noout -serial | sed 's/^/  User2: /'
openssl x509 -in "$CERT_DIR/user3_revoked_cert.pem" -noout -serial | sed 's/^/  User3 (revoked): /'
echo ""

