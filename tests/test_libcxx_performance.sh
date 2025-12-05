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
# Performance comparison test: libc++ vs libstdc++
# Tests the impact of using libc++ on OCSP server performance

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="$PROJECT_DIR/build"
TEST_DURATION=30  # seconds
CERT_DIR="ocsp_certs_256"
HOST="localhost"
PORT=8080

export VIRTUAL_ENV=/home/vesso/venv-openmpi-clang
export PATH=$VIRTUAL_ENV/bin:${PATH}
export LD_LIBRARY_PATH=$VIRTUAL_ENV/lib:${LD_LIBRARY_PATH}

cd "$PROJECT_DIR"

echo "=========================================="
echo "libc++ vs libstdc++ Performance Test"
echo "=========================================="
echo ""

# Check if certificates exist
if [ ! -d "$CERT_DIR" ]; then
    echo "Error: Certificate directory not found: $CERT_DIR"
    exit 1
fi

# Function to run performance test
run_performance_test() {
    local stdlib_name=$1
    local server_binary=$2
    
    echo "----------------------------------------"
    echo "Testing with: $stdlib_name"
    echo "----------------------------------------"
    
    # Start server
    echo "Starting server..."
    cd "$PROJECT_DIR"
    mpirun --oversubscribe -np 2 "$server_binary" "$PORT" "$CERT_DIR" 1 > /tmp/ocsp_test_${stdlib_name}.log 2>&1 &
    SERVER_PID=$!
    
    # Wait for server to start
    sleep 3
    
    # Check if server is running
    if ! kill -0 $SERVER_PID 2>/dev/null; then
        echo "Error: Server failed to start"
        cat /tmp/ocsp_test_${stdlib_name}.log
        echo "0|0"
        return 1
    fi
    
    # Run performance test
    echo "Running performance test for ${TEST_DURATION} seconds..."
    cd "$SCRIPT_DIR"
    python3 continuous_load.py --host "$HOST" --port "$PORT" --cert-dir "$PROJECT_DIR/$CERT_DIR" --duration "$TEST_DURATION" --threads 50 > /tmp/ocsp_perf_${stdlib_name}.log 2>&1
    
    # Extract results - look for "Throughput:" line
    local req_per_sec=$(grep "Throughput:" /tmp/ocsp_perf_${stdlib_name}.log 2>/dev/null | grep -oE '[0-9]+\.[0-9]+' | head -1 || echo "0")
    local total_requests=$(grep "Successful:" /tmp/ocsp_perf_${stdlib_name}.log 2>/dev/null | grep -oE '[0-9]+' | head -1 || echo "0")
    
    echo "Results:"
    echo "  Requests per second: $req_per_sec"
    echo "  Total requests: $total_requests"
    echo ""
    
    # Stop server
    echo "Stopping server..."
    pkill -f "ocsp_server.*$PORT" 2>/dev/null || true
    kill $SERVER_PID 2>/dev/null || true
    wait $SERVER_PID 2>/dev/null || true
    sleep 2
    
    # Return results on stdout (not stderr)
    echo "$req_per_sec|$total_requests" >&1
}

# Test 1: libc++ (current build)
echo "Test 1: libc++ (LLVM C++ standard library)"
echo "=========================================="
LIBCXX_RESULTS=$(run_performance_test "libcxx" "$BUILD_DIR/ocsp_mpi_server" 2>&1 | grep -E "^[0-9]+\.[0-9]+\|[0-9]+$" | tail -1)
LIBCXX_RPS=$(echo "$LIBCXX_RESULTS" | cut -d'|' -f1)
LIBCXX_TOTAL=$(echo "$LIBCXX_RESULTS" | cut -d'|' -f2)

# Temporarily disable libc++ and rebuild with libstdc++
echo ""
echo "Rebuilding with libstdc++ (GCC C++ standard library)..."
cd "$PROJECT_DIR"

# Backup CMakeLists.txt
cp CMakeLists.txt CMakeLists.txt.backup_perf_test

# Temporarily disable libc++ detection
sed -i 's/check_cxx_compiler_flag("-stdlib=libc++" HAVE_LIBCXX)/set(HAVE_LIBCXX FALSE)/' CMakeLists.txt

# Rebuild
rm -rf "$BUILD_DIR"
cmake -B build -DCMAKE_CXX_COMPILER=$VIRTUAL_ENV/bin/clang++ -DCMAKE_BUILD_TYPE=Release > /dev/null 2>&1
cmake --build build --target ocsp_mpi_server > /dev/null 2>&1

# Verify it's using libstdc++
if ldd "$BUILD_DIR/ocsp_mpi_server" 2>/dev/null | grep -q "libstdc++"; then
    echo "Build verified: Using libstdc++"
else
    echo "Warning: Could not verify libstdc++ usage"
fi

# Test 2: libstdc++
echo ""
echo "Test 2: libstdc++ (GCC C++ standard library)"
echo "=========================================="
STDCPP_RESULTS=$(run_performance_test "libstdcpp" "$BUILD_DIR/ocsp_mpi_server" 2>&1 | grep -E "^[0-9]+\.[0-9]+\|[0-9]+$" | tail -1)
STDCPP_RPS=$(echo "$STDCPP_RESULTS" | cut -d'|' -f1)
STDCPP_TOTAL=$(echo "$STDCPP_RESULTS" | cut -d'|' -f2)

# Restore CMakeLists.txt
mv CMakeLists.txt.backup_perf_test CMakeLists.txt

# Rebuild with libc++ again
echo ""
echo "Rebuilding with libc++ again..."
rm -rf "$BUILD_DIR"
cmake -B build -DCMAKE_CXX_COMPILER=$VIRTUAL_ENV/bin/clang++ -DCMAKE_BUILD_TYPE=Release > /dev/null 2>&1
cmake --build build --target ocsp_mpi_server > /dev/null 2>&1

# Print comparison
echo ""
echo "=========================================="
echo "Performance Comparison Results"
echo "=========================================="
echo ""
printf "%-20s %15s %15s\n" "C++ Library" "Req/sec" "Total Requests"
echo "--------------------------------------------------------"
printf "%-20s %15s %15s\n" "libc++ (LLVM)" "$LIBCXX_RPS" "$LIBCXX_TOTAL"
printf "%-20s %15s %15s\n" "libstdc++ (GCC)" "$STDCPP_RPS" "$STDCPP_TOTAL"
echo ""

# Calculate improvement
if [ "$LIBCXX_RPS" != "0" ] && [ "$STDCPP_RPS" != "0" ] && [ -n "$LIBCXX_RPS" ] && [ -n "$STDCPP_RPS" ]; then
    # Use awk for floating point calculation (more reliable than bc)
    IMPROVEMENT=$(awk -v libcxx="$LIBCXX_RPS" -v stdcpp="$STDCPP_RPS" 'BEGIN {printf "%.2f", ((libcxx - stdcpp) * 100 / stdcpp)}')
    echo "Performance difference: ${IMPROVEMENT}%"
    if (( $(echo "$IMPROVEMENT > 0" | bc -l 2>/dev/null || echo "0") )); then
        echo "libc++ is ${IMPROVEMENT}% faster"
    elif (( $(echo "$IMPROVEMENT < 0" | bc -l 2>/dev/null || echo "0") )); then
        ABS_IMPROVEMENT=${IMPROVEMENT#-}
        echo "libstdc++ is ${ABS_IMPROVEMENT}% faster"
    else
        echo "Performance is similar"
    fi
else
    echo "Warning: Could not extract performance metrics"
    echo "  libc++ RPS: $LIBCXX_RPS"
    echo "  libstdc++ RPS: $STDCPP_RPS"
fi

echo ""
echo "Test logs saved in /tmp/ocsp_perf_*.log"
echo "=========================================="

