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
# Performance comparison: C++17 vs C++20
# Tests OCSP server performance with both C++ standards

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_ROOT"

# Load virtual environment
export VIRTUAL_ENV=/home/vesso/venv-openmpi-clang
export PATH=$VIRTUAL_ENV/bin:${PATH}
export LD_LIBRARY_PATH=$VIRTUAL_ENV/lib:${LD_LIBRARY_PATH}

# Test configuration
TEST_DURATION=30
CLIENT_THREADS=50
MPI_PROCESSES=2
PORT=8080
CERT_DIR="ocsp_certs_256"

echo "=========================================="
echo "C++17 vs C++20 Performance Comparison"
echo "=========================================="
echo "Test Duration: ${TEST_DURATION} seconds"
echo "Client Threads: ${CLIENT_THREADS}"
echo "MPI Processes: ${MPI_PROCESSES}"
echo "Port: ${PORT}"
echo "Certificate Dir: ${CERT_DIR}"
echo "=========================================="
echo ""

# Function to build with specific C++ standard
build_with_standard() {
    local std=$1
    local build_dir="build_cpp${std}"
    
    echo "Building with C++${std}..."
    rm -rf "$build_dir"
    
    # Temporarily modify CMakeLists.txt
    sed -i.bak "s/set(CMAKE_CXX_STANDARD [0-9]*)/set(CMAKE_CXX_STANDARD ${std})/" CMakeLists.txt
    
    cmake -B "$build_dir" -DCMAKE_CXX_COMPILER=clang++
    cmake --build "$build_dir" --target ocsp_server
    
    # Restore CMakeLists.txt
    mv CMakeLists.txt.bak CMakeLists.txt
    
    echo "Build complete: ${build_dir}/ocsp_mpi_server"
    echo ""
}

# Function to run performance test
run_performance_test() {
    local build_dir=$1
    local std=$2
    local output_file="perf_cpp${std}.txt"
    
    echo "Starting server (C++${std})..."
    systemctl --user stop ocsp-mpi-lite 2>/dev/null || true
    pkill -f ocsp_server 2>/dev/null || true
    sleep 2
    
    # Start server with MPI in background
    cd "$PROJECT_ROOT"
    mpirun --oversubscribe -np "$MPI_PROCESSES" "$build_dir/ocsp_mpi_server" "$PORT" "$CERT_DIR" 1 > /tmp/ocsp_server_${std}.log 2>&1 &
    SERVER_PID=$!
    sleep 5
    
    # Check if server is running
    if ! kill -0 $SERVER_PID 2>/dev/null; then
        echo "ERROR: Server failed to start!"
        cat /tmp/ocsp_server_${std}.log
        return 1
    fi
    
    # Check if port is listening
    local port_check=0
    for i in {1..10}; do
        if ss -tlnp | grep -q ":$PORT "; then
            port_check=1
            break
        fi
        sleep 1
    done
    
    if [ $port_check -eq 0 ]; then
        echo "ERROR: Server not listening on port $PORT"
        cat /tmp/ocsp_server_${std}.log
        kill $SERVER_PID 2>/dev/null || true
        return 1
    fi
    
    echo "Server started (PID: $SERVER_PID)"
    echo "Running performance test..."
    
    # Run performance test
    python3 "$SCRIPT_DIR/continuous_load.py" --host localhost --port "$PORT" --duration "$TEST_DURATION" --threads "$CLIENT_THREADS" --cert-dir "$CERT_DIR" > "$output_file" 2>&1
    
    # Stop server
    pkill -f ocsp_server 2>/dev/null || true
    kill $SERVER_PID 2>/dev/null || true
    wait $SERVER_PID 2>/dev/null || true
    sleep 2
    
    # Extract results
    local req_per_sec=$(grep -E "Requests per second|requests/sec" "$output_file" | grep -oE "[0-9]+\.[0-9]+" | head -1)
    local total_requests=$(grep -E "Total requests|Total successful" "$output_file" | grep -oE "[0-9]+" | head -1)
    
    if [ -z "$req_per_sec" ]; then
        req_per_sec="0"
    fi
    if [ -z "$total_requests" ]; then
        total_requests="0"
    fi
    
    echo "C++${std} Results:"
    echo "  Requests/sec: ${req_per_sec}"
    echo "  Total requests: ${total_requests}"
    echo ""
    
    # Save results
    echo "C++${std},${req_per_sec},${total_requests}" >> perf_results.csv
}

# Create results file
echo "Standard,Requests/sec,Total_Requests" > perf_results.csv

# Build C++17 version
build_with_standard 17

# Build C++20 version
build_with_standard 20

# Run tests
echo "=========================================="
echo "Running Performance Tests"
echo "=========================================="
echo ""

run_performance_test "build_cpp17" 17
run_performance_test "build_cpp20" 20

# Compare results
echo "=========================================="
echo "Performance Comparison Results"
echo "=========================================="
cat perf_results.csv
echo ""

# Calculate improvement
cpp17_req=$(grep "^C++17," perf_results.csv | cut -d',' -f2)
cpp20_req=$(grep "^C++20," perf_results.csv | cut -d',' -f2)

if [ -n "$cpp17_req" ] && [ -n "$cpp20_req" ]; then
    improvement=$(echo "scale=2; (($cpp20_req - $cpp17_req) / $cpp17_req) * 100" | bc)
    echo "Performance Improvement: ${improvement}%"
    echo ""
    
    if (( $(echo "$improvement > 0" | bc -l) )); then
        echo "✓ C++20 is ${improvement}% faster than C++17"
    elif (( $(echo "$improvement < 0" | bc -l) )); then
        echo "✗ C++20 is ${improvement#-}% slower than C++17"
    else
        echo "= Performance is equivalent"
    fi
fi

echo ""
echo "Test complete. Results saved to perf_results.csv"

