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
# Performance test: 2, 4, and 6 MPI processes with 384-bit ECDSA certificates
# Tests different MPI binding configurations

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_ROOT"

export VIRTUAL_ENV=/home/vesso/venv-openmpi-clang
export PATH=$VIRTUAL_ENV/bin:${PATH}
export LD_LIBRARY_PATH=$VIRTUAL_ENV/lib:${LD_LIBRARY_PATH}

CERT_DIR="ocsp_certs_384"
PORT=8080
DURATION=30
CLIENT_THREADS=50

echo "============================================================"
echo "MPI Performance Test: 2, 4, 6 processes with 384-bit ECDSA"
echo "============================================================"
echo "Certificate directory: $CERT_DIR"
echo "Test duration: $DURATION seconds"
echo "Client threads: $CLIENT_THREADS"
echo "============================================================"
echo ""

# Check if server binary exists
if [[ ! -f "$PROJECT_ROOT/build/ocsp_mpi_server" ]]; then
    echo "ERROR: Server binary not found at $PROJECT_ROOT/build/ocsp_mpi_server"
    echo "Please build the server first: cd $PROJECT_ROOT && cmake -B build && cmake --build build"
    exit 1
fi

# Check if certificate directory exists
if [[ ! -d "$PROJECT_ROOT/$CERT_DIR" ]]; then
    echo "ERROR: Certificate directory not found: $PROJECT_ROOT/$CERT_DIR"
    exit 1
fi

declare -A results

test_mpi_config() {
    local mpi_tasks=$1
    local binding=$2
    local test_name="${mpi_tasks}mpi_${binding}"
    
    echo "============================================================"
    echo "Test: $mpi_tasks MPI processes, binding: $binding"
    echo "============================================================"
    
    # Stop any running server
    pkill -9 -f ocsp_mpi_server 2>/dev/null || true
    pkill -9 -f mpirun 2>/dev/null || true
    sleep 2
    
    # Build mpirun command based on binding
    local mpirun_cmd="mpirun --oversubscribe"
    case "$binding" in
        "oversubscribe")
            # Already added above
            ;;
        "oversubscribe-bind-core")
            mpirun_cmd="$mpirun_cmd --bind-to core"
            ;;
        "oversubscribe-bind-socket")
            mpirun_cmd="$mpirun_cmd --bind-to socket"
            ;;
        "oversubscribe-bind-none")
            mpirun_cmd="$mpirun_cmd --bind-to none"
            ;;
        "default")
            # Use oversubscribe for default too
            ;;
    esac
    
    # Start server
    echo "Starting server: $mpirun_cmd -np $mpi_tasks $PROJECT_ROOT/build/ocsp_mpi_server --enable-logging $PORT $CERT_DIR 1"
    $mpirun_cmd -np $mpi_tasks "$PROJECT_ROOT/build/ocsp_mpi_server" --enable-logging $PORT $CERT_DIR 1 > /tmp/test_${test_name}.log 2>&1 &
    SERVER_PID=$!
    
    # Wait for server to start
    echo "Waiting for server to start..."
    sleep 5
    
    # Check if server is running
    if ! kill -0 $SERVER_PID 2>/dev/null; then
        echo "ERROR: Server failed to start!"
        cat /tmp/test_${test_name}.log
        results[$test_name]="ERROR"
        return 1
    fi
    
    # Check if port is listening
    if ! ss -tlnp | grep -q ":$PORT "; then
        echo "ERROR: Server is not listening on port $PORT"
        cat /tmp/test_${test_name}.log | tail -20
        kill $SERVER_PID 2>/dev/null || true
        results[$test_name]="ERROR"
        return 1
    fi
    
    # Run load test
    echo "Running load test..."
    python3 "$SCRIPT_DIR/continuous_load.py" --host localhost --port $PORT --duration $DURATION --threads $CLIENT_THREADS > /tmp/result_${test_name}.log 2>&1
    
    sleep 2
    
    # Extract results
    THRU=$(grep "Throughput:" /tmp/result_${test_name}.log | awk '{print $2}')
    SUCCESS=$(grep "Successful:" /tmp/result_${test_name}.log | awk '{print $2}')
    FAILED=$(grep "Failed:" /tmp/result_${test_name}.log | awk '{print $2}')
    
    # Stop server
    kill $SERVER_PID 2>/dev/null || true
    pkill -9 -f ocsp_mpi_server 2>/dev/null || true
    pkill -9 -f mpirun 2>/dev/null || true
    sleep 2
    
    if [ -n "$THRU" ]; then
        echo "  Throughput: $THRU req/s"
        echo "  Successful: $SUCCESS"
        echo "  Failed: $FAILED"
        results[$test_name]=$THRU
    else
        echo "  ERROR: No throughput data"
        cat /tmp/result_${test_name}.log | tail -10
        results[$test_name]="ERROR"
    fi
    echo ""
}

# Test configurations
# Use --oversubscribe for all tests to allow more processes than cores
echo "Testing with --oversubscribe (allows more processes than cores)..."
test_mpi_config 2 "oversubscribe"
test_mpi_config 4 "oversubscribe"
test_mpi_config 6 "oversubscribe"

echo "Testing with --oversubscribe --bind-to core..."
test_mpi_config 2 "oversubscribe-bind-core"
test_mpi_config 4 "oversubscribe-bind-core"
test_mpi_config 6 "oversubscribe-bind-core"

# Print results summary
echo "============================================================"
echo "RESULTS SUMMARY"
echo "============================================================"
echo ""
printf "%-20s | %-15s | %-15s\n" "Configuration" "Binding" "Throughput"
echo "------------------------------------------------------------"

for mpi in 2 4 6; do
    for binding in "oversubscribe" "oversubscribe-bind-core"; do
        test_name="${mpi}mpi_${binding}"
        if [ -n "${results[$test_name]}" ] && [ "${results[$test_name]}" != "ERROR" ]; then
            printf "%-20s | %-15s | %-15s\n" "$mpi MPI processes" "$binding" "${results[$test_name]}"
        elif [ "${results[$test_name]}" == "ERROR" ]; then
            printf "%-20s | %-15s | %-15s\n" "$mpi MPI processes" "$binding" "ERROR"
        fi
    done
done

echo ""
echo "============================================================"
echo "Best Configuration:"
echo "============================================================"

best_throughput=0
best_config=""
for config in "${!results[@]}"; do
    if [ "${results[$config]}" != "ERROR" ]; then
        throughput_num=$(echo "${results[$config]}" | sed 's/req\/s//' | tr -d ' ')
        if [ -n "$throughput_num" ] && (( $(echo "$throughput_num > $best_throughput" | bc -l) )); then
            best_throughput=$throughput_num
            best_config=$config
        fi
    fi
done

if [ -n "$best_config" ]; then
    echo "Best: $best_config with ${results[$best_config]}"
else
    echo "No valid results found"
fi

echo ""
echo "Test complete! Results saved in /tmp/result_*mpi*.log"
echo "Server logs saved in /tmp/test_*mpi*.log"

