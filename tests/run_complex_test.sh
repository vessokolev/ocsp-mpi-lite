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
# Wrapper script to run complex multi-issuer tests
# Starts server, runs tests, then stops server
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OCSP_SERVER_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="$OCSP_SERVER_DIR/build"

CERT_DIR="${1:-complex_test_certs}"
ISSUERS_DIR="${2:-complex_test_issuers}"
HOST="${3:-localhost}"
PORT="${4:-8080}"

# Check if server binary exists
if [ ! -f "$BUILD_DIR/ocsp_mpi_server" ]; then
    echo "Error: Server binary not found at $BUILD_DIR/ocsp_mpi_server"
    echo "Please build the server first: cd $OCSP_SERVER_DIR && cmake --build build"
    exit 1
fi

# Set environment variables
export VIRTUAL_ENV=/home/vesso/virt-env-1
export PATH=$VIRTUAL_ENV/bin:$PATH
export LD_LIBRARY_PATH=$VIRTUAL_ENV/lib:$LD_LIBRARY_PATH

# Kill any existing server
pkill -9 -f ocsp_mpi_server 2>/dev/null || true
sleep 2

# Convert to absolute paths
if [ ! "${CERT_DIR:0:1}" = "/" ]; then
    CERT_DIR="$(cd "$(dirname "$CERT_DIR")" && pwd)/$(basename "$CERT_DIR")"
fi
if [ ! "${ISSUERS_DIR:0:1}" = "/" ]; then
    ISSUERS_DIR="$(cd "$(dirname "$ISSUERS_DIR")" && pwd)/$(basename "$ISSUERS_DIR")"
fi

# Start server
echo "=========================================="
echo "Starting OCSP server..."
echo "=========================================="
echo "Issuers directory: $ISSUERS_DIR"
cd "$OCSP_SERVER_DIR"
mpirun --oversubscribe -np 1 "$BUILD_DIR/ocsp_mpi_server" --issuers-dir "$ISSUERS_DIR" "$PORT" 384 1 > /tmp/ocsp_complex_server.log 2>&1 &
SERVER_PID=$!

echo "Server started with PID: $SERVER_PID"
echo "Waiting for server to be ready..."
sleep 6

# Check if server is running
if ! ps -p $SERVER_PID > /dev/null 2>&1; then
    echo "Error: Server failed to start"
    echo "Server log:"
    cat /tmp/ocsp_complex_server.log
    exit 1
fi

# Check if server is listening
if ! netstat -tuln 2>/dev/null | grep -q ":$PORT " && ! ss -tuln 2>/dev/null | grep -q ":$PORT "; then
    echo "Warning: Server may not be listening on port $PORT"
    echo "Server log:"
    tail -20 /tmp/ocsp_complex_server.log
fi

echo "Server is ready"
echo ""

# Run tests
echo "=========================================="
echo "Running tests..."
echo "=========================================="
cd "$(dirname "$CERT_DIR")"
"$SCRIPT_DIR/test_complex_multi_issuer_openssl.sh" "$CERT_DIR" "$ISSUERS_DIR" "$HOST" "$PORT"
TEST_EXIT=$?

# Stop server
echo ""
echo "=========================================="
echo "Stopping server..."
echo "=========================================="
pkill -9 -f ocsp_mpi_server 2>/dev/null || true
sleep 1

# Show server log if tests failed
if [ $TEST_EXIT -ne 0 ]; then
    echo ""
    echo "=========================================="
    echo "Server log (last 30 lines):"
    echo "=========================================="
    tail -30 /tmp/ocsp_complex_server.log
fi

exit $TEST_EXIT

