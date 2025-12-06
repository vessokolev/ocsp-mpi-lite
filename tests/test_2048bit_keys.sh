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
# Test with 2048-bit RSA keys to isolate key size impact

set -e

export VIRTUAL_ENV=/home/vesso/venv-openmpi-clang
export PATH=$VIRTUAL_ENV/bin:${PATH}
export LD_LIBRARY_PATH=$VIRTUAL_ENV/lib:${LD_LIBRARY_PATH}

CERT_DIR="ocsp_certs_2048"
PORT=8080
REQUESTS=5000
THREADS=30
WORKER_THREADS=1

echo "============================================================"
echo "Testing with 2048-bit RSA keys (default size)"
echo "============================================================"
echo "Certificates: $CERT_DIR"
echo "Port: $PORT"
echo "Requests: $REQUESTS"
echo "Client threads: $THREADS"
echo "Worker threads: $WORKER_THREADS (1 per MPI rank)"
echo ""

# Kill any existing server
pkill -9 -f ocsp_server || true
pkill -9 -f mpirun || true
sleep 2

# Start server
echo "Starting server..."
mpirun -np 1 ./build/ocsp_mpi_server $PORT 2048 $CERT_DIR $WORKER_THREADS > /tmp/test_2048bit_server.log 2>&1 &
SERVER_PID=$!
sleep 5

# Create OCSP request
echo "Creating OCSP request..."
ocsp_request_file="/tmp/ocsp_request_2048.der"
openssl ocsp -issuer $CERT_DIR/sub_ca_cert.pem -cert $CERT_DIR/user1_cert.pem -reqout $ocsp_request_file 2>/dev/null
if [ $? -ne 0 ]; then
    echo "ERROR: Failed to create OCSP request"
    pkill -9 -f ocsp_server
    pkill -9 -f mpirun
    exit 1
fi

# Run benchmark
echo "Running benchmark..."
python3 << PYEOF
import socket
import time
from concurrent.futures import ThreadPoolExecutor

port = $PORT
num_requests = $REQUESTS
num_threads = $THREADS

# Read OCSP request from file
with open('$ocsp_request_file', 'rb') as f:
    ocsp_request = f.read()

def send_request():
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5.0)
        sock.connect(('localhost', port))
        http_request = f"POST / HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Type: application/ocsp-request\r\nContent-Length: {len(ocsp_request)}\r\nConnection: close\r\n\r\n"
        sock.sendall(http_request.encode('ascii'))
        sock.sendall(ocsp_request)
        response = sock.recv(4096)
        sock.close()
        return b'HTTP/1.1 200' in response or b'HTTP/1.0 200' in response
    except:
        return False

success = 0
failed = 0
start = time.time()

with ThreadPoolExecutor(max_workers=num_threads) as executor:
    futures = [executor.submit(send_request) for _ in range(num_requests)]
    for future in futures:
        if future.result():
            success += 1
        else:
            failed += 1

elapsed = time.time() - start
throughput = success / elapsed if elapsed > 0 else 0

print(f"Results:")
print(f"  Successful: {success}/{num_requests}")
print(f"  Failed: {failed}")
print(f"  Time: {elapsed:.2f}s")
print(f"  Throughput: {throughput:.2f} req/s")
print(f"")
print(f"Target (original): 4,677 req/s")
print(f"Current (2048-bit RSA): {throughput:.2f} req/s")
PYEOF

# Cleanup
pkill -9 -f ocsp_server
pkill -9 -f mpirun

