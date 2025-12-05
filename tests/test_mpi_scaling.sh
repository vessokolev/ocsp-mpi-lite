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
# Test MPI scaling: 1, 2, 4, 8 MPI ranks, each with 1 worker thread
# Each MPI rank has its own RNG, so there should be NO RNG locking between ranks!

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_ROOT"

export VIRTUAL_ENV=/home/vesso/venv-openmpi-clang
export PATH=$VIRTUAL_ENV/bin:${PATH}
export LD_LIBRARY_PATH=$VIRTUAL_ENV/lib:${LD_LIBRARY_PATH}

CERT_DIR="ocsp_certs_256"
PORT=8080
DURATION=8
THREADS=50
WORKER_THREADS=1

echo "============================================================"
echo "Testing MPI Scaling: Each MPI rank has its own RNG!"
echo "Configuration: 1 worker thread per MPI rank"
echo "============================================================"
echo ""

declare -A results

# Test function
test_mpi() {
    local mpi_ranks=$1
    local test_name="${mpi_ranks}mpi"
    
    echo "=== Test: $mpi_ranks MPI ranks × $WORKER_THREADS thread ==="
    pkill -9 -f ocsp_mpi_server 2>/dev/null || true
    pkill -9 -f mpirun 2>/dev/null || true
    sleep 2
    
    if [ $mpi_ranks -gt 4 ]; then
        mpirun --oversubscribe -np $mpi_ranks ./build/ocsp_mpi_server $PORT 256 $CERT_DIR $WORKER_THREADS > /tmp/test_${test_name}.log 2>&1 &
    else
        mpirun -np $mpi_ranks ./build/ocsp_mpi_server $PORT 256 $CERT_DIR $WORKER_THREADS > /tmp/test_${test_name}.log 2>&1 &
    fi
    SERVER_PID=$!
    sleep 6
    
    if ! pgrep -f "ocsp_mpi_server" > /dev/null 2>&1; then
        echo "  ERROR: Server failed to start!"
        cat /tmp/test_${test_name}.log | tail -20
        results[$mpi_ranks]="ERROR"
        return 1
    fi
    
    python3 "$SCRIPT_DIR/continuous_load.py" --duration $DURATION --threads $THREADS --port $PORT > /tmp/result_${test_name}.log 2>&1
    sleep 1
    
    THRU=$(grep "Throughput:" /tmp/result_${test_name}.log | awk '{print $2}')
    if [ -n "$THRU" ]; then
        echo "  Throughput: $THRU req/s"
        results[$mpi_ranks]=$THRU
    else
        echo "  ERROR: No throughput data"
        results[$mpi_ranks]="ERROR"
    fi
    
    pkill -9 -f ocsp_mpi_server 2>/dev/null || true
    pkill -9 -f mpirun 2>/dev/null || true
    sleep 2
    echo ""
}

# Run all tests
test_mpi 1
test_mpi 2
test_mpi 4
test_mpi 8

# Analysis
echo "============================================================"
echo "Results"
echo "============================================================"
for mpi in 1 2 4 8; do
    if [ -n "${results[$mpi]}" ] && [ "${results[$mpi]}" != "ERROR" ]; then
        echo "$mpi MPI rank × $WORKER_THREADS thread: ${results[$mpi]} req/s"
    else
        echo "$mpi MPI rank × $WORKER_THREADS thread: ERROR"
    fi
done
echo ""

# Calculate scaling
if [ -n "${results[1]}" ] && [ "${results[1]}" != "ERROR" ]; then
    BASE=${results[1]}
    echo "Scaling vs 1 MPI rank:"
    for mpi in 2 4 8; do
        if [ -n "${results[$mpi]}" ] && [ "${results[$mpi]}" != "ERROR" ]; then
            RATIO=$(echo "${results[$mpi]} $BASE" | awk '{printf "%.2f", $1/$2}')
            EXPECTED=$mpi
            echo "  $mpi MPI ranks: ${RATIO}x (expected: ~${EXPECTED}x)"
            if (( $(echo "$RATIO < $mpi * 0.7" | bc -l 2>/dev/null || echo "0") )); then
                echo "    → WARNING: Poor scaling!"
            else
                echo "    → Good scaling!"
            fi
        fi
    done
fi

echo ""
echo "Expected: Each MPI rank has its own RNG, so scaling should be linear!"
echo "If scaling is NOT linear, there's a bottleneck we haven't identified!"
