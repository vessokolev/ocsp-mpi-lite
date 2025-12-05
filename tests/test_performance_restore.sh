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
# Test current code performance and compare to original 4,744 req/s

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_DIR"

export VIRTUAL_ENV=/home/vesso/venv-openmpi-clang
export PATH=$VIRTUAL_ENV/bin:${PATH}
export LD_LIBRARY_PATH=$VIRTUAL_ENV/lib:${LD_LIBRARY_PATH}

SERVER_PORT=8080
CERT_DIR="ocsp_certs"
TEST_DURATION=10
CLIENT_THREADS=50
MPI_PROCESSES=1
WORKER_THREADS=1

echo "============================================================"
echo "Performance Test - Restoring Original Performance"
echo "============================================================"
echo "Target: 4,744 req/s (original baseline)"
echo "Configuration: $MPI_PROCESSES MPI rank × $WORKER_THREADS thread"
echo "Test: continuous_load.py --duration $TEST_DURATION --threads $CLIENT_THREADS"
echo "============================================================"
echo ""

# Cleanup
cleanup() {
    pkill -9 -f ocsp_server || true
    pkill -9 -f mpirun || true
    sleep 2
}

cleanup

echo "Starting server..."
mpirun -np $MPI_PROCESSES ./build/ocsp_mpi_server $SERVER_PORT 384 $CERT_DIR $WORKER_THREADS \
    > /tmp/performance_test_server.log 2>&1 &
SERVER_PID=$!

echo "Waiting for server to start..."
sleep 5

# Check if server is running
if ! ps -p $SERVER_PID > /dev/null 2>&1; then
    echo "ERROR: Server failed to start!"
    echo "Server log:"
    cat /tmp/performance_test_server.log | tail -30
    exit 1
fi

echo "Server running (PID: $SERVER_PID)"
echo ""

# Check server is accepting connections
if ! nc -z localhost $SERVER_PORT 2>/dev/null; then
    echo "WARNING: Server not accepting connections on port $SERVER_PORT"
    echo "Server log:"
    cat /tmp/performance_test_server.log | tail -20
fi

echo "Running performance test..."
echo ""

# Run test
python3 "$SCRIPT_DIR/continuous_load.py" --duration $TEST_DURATION --threads $CLIENT_THREADS --port $SERVER_PORT 2>&1 | tee /tmp/performance_test_result.log

echo ""
echo "============================================================"
echo "Results"
echo "============================================================"

THROUGHPUT=$(grep "Throughput:" /tmp/performance_test_result.log | awk '{print $2}' || echo "N/A")
SUCCESSFUL=$(grep "Successful:" /tmp/performance_test_result.log | awk '{print $2}' || echo "N/A")
FAILED=$(grep "Failed:" /tmp/performance_test_result.log | awk '{print $2}' || echo "N/A")

echo "Current throughput: $THROUGHPUT req/s"
echo "Target throughput:  4,744 req/s"
echo "Successful: $SUCCESSFUL"
echo "Failed: $FAILED"
echo ""

if [ "$THROUGHPUT" != "N/A" ]; then
    # Compare (basic comparison)
    THROUGHPUT_NUM=$(echo "$THROUGHPUT" | sed 's/req\/s//' | tr -d ' ')
    TARGET=4744
    if (( $(echo "$THROUGHPUT_NUM < $TARGET" | bc -l 2>/dev/null || echo "1") )); then
        DIFF=$(echo "$TARGET - $THROUGHPUT_NUM" | bc -l 2>/dev/null || echo "0")
        PERCENT=$(echo "scale=1; ($THROUGHPUT_NUM / $TARGET) * 100" | bc -l 2>/dev/null || echo "0")
        echo "Performance: ${PERCENT}% of target"
        echo "Difference: -$DIFF req/s"
        echo ""
        echo "NEEDS IMPROVEMENT!"
    else
        echo "PERFORMANCE RESTORED OR EXCEEDED!"
    fi
fi

cleanup

echo "============================================================"

