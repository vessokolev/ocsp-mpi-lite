#!/bin/bash --norc --noprofile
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
# Simple OCSP client test script
# Tests both valid and revoked certificates
#

set -e

CERT_DIR="${1:-ocsp_certs}"
HOST="${2:-localhost}"
PORT="${3:-8080}"

echo "=========================================="
echo "OCSP Client Test"
echo "=========================================="
echo "Certificate directory: $CERT_DIR"
echo "OCSP server: $HOST:$PORT"
echo ""

# Check if certificates exist
if [ ! -f "$CERT_DIR/user1_cert.pem" ] || [ ! -f "$CERT_DIR/user2_cert.pem" ] || [ ! -f "$CERT_DIR/user3_revoked_cert.pem" ]; then
    echo "Error: User certificates not found. Please run bin/generate_test_certs.sh first"
    exit 1
fi

if [ ! -f "$CERT_DIR/sub_ca_cert.pem" ]; then
    echo "Error: Sub-CA certificate not found"
    exit 1
fi

# Test 1: Valid certificate (user1)
echo "Test 1: Checking valid certificate (user1)..."
echo "Certificate: user1_cert.pem"
openssl ocsp -issuer "$CERT_DIR/sub_ca_cert.pem" \
    -cert "$CERT_DIR/user1_cert.pem" \
    -url http://$HOST:$PORT \
    -CAfile "$CERT_DIR/root_ca_cert.pem" \
    -verify_other "$CERT_DIR/ocsp_responder_cert.pem" \
    -resp_text 2>&1 | head -20

echo ""
echo "---"
echo ""

# Test 2: Valid certificate (user2)
echo "Test 2: Checking valid certificate (user2)..."
echo "Certificate: user2_cert.pem"
openssl ocsp -issuer "$CERT_DIR/sub_ca_cert.pem" \
    -cert "$CERT_DIR/user2_cert.pem" \
    -url http://$HOST:$PORT \
    -CAfile "$CERT_DIR/root_ca_cert.pem" \
    -verify_other "$CERT_DIR/ocsp_responder_cert.pem" \
    -resp_text 2>&1 | head -20

echo ""
echo "---"
echo ""

# Test 3: Revoked certificate (user3)
echo "Test 3: Checking revoked certificate (user3)..."
echo "Certificate: user3_revoked_cert.pem"
openssl ocsp -issuer "$CERT_DIR/sub_ca_cert.pem" \
    -cert "$CERT_DIR/user3_revoked_cert.pem" \
    -url http://$HOST:$PORT \
    -CAfile "$CERT_DIR/root_ca_cert.pem" \
    -verify_other "$CERT_DIR/ocsp_responder_cert.pem" \
    -resp_text 2>&1 | head -20

echo ""
echo "=========================================="
echo "Test completed!"
echo "=========================================="
echo ""
echo "Expected results:"
echo "  - user1_cert.pem: GOOD"
echo "  - user2_cert.pem: GOOD"
echo "  - user3_revoked_cert.pem: REVOKED"
echo ""

