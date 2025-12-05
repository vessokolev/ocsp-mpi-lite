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
# Test MPI scaling: 2, 4, and 6 MPI processes
# Each MPI process has its own RNG, so there should be NO RNG locking between processes!
# This script modifies the existing systemd service configuration

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_ROOT"

export VIRTUAL_ENV=/home/vesso/venv-openmpi-clang
export PATH=$VIRTUAL_ENV/bin:${PATH}
export LD_LIBRARY_PATH=$VIRTUAL_ENV/lib:${LD_LIBRARY_PATH}

CERT_DIR="ocsp_certs_256"
PORT=8080
DURATION=10
THREADS=50
WORKER_THREADS=1
SERVICE_FILE=~/.config/systemd/user/ocsp-mpi-lite.service

echo "============================================================"
echo "Testing MPI Scaling: 2, 4, and 6 MPI processes"
echo "============================================================"
echo "Configuration: Each MPI process has $WORKER_THREADS worker thread"
echo "Test: continuous_load.py --duration $DURATION --threads $THREADS"
echo "============================================================"
echo ""

# Backup original service file
if [ -f "$SERVICE_FILE" ]; then
    cp "$SERVICE_FILE" "$SERVICE_FILE.backup"
    echo "Backed up original service file to $SERVICE_FILE.backup"
fi

declare -A results

test_mpi() {
    local mpi_tasks=$1
    local test_name="${mpi_tasks}mpi"
    
    echo "=== Test: $mpi_tasks MPI × $WORKER_THREADS thread ==="
    
    # Stop any running server
    systemctl --user stop ocsp-mpi-lite.service 2>/dev/null || true
    sleep 2
    
    # Update the existing systemd service file with new MPI configuration
    echo "  Updating systemd service configuration for $mpi_tasks MPI processes..."
    sed -i "s|--mpi [0-9]*|--mpi $mpi_tasks|g" "$SERVICE_FILE"
    
    # Reload systemd and start service
    systemctl --user daemon-reload
    echo "  Starting server via systemd..."
    systemctl --user start ocsp-mpi-lite.service
    sleep 6
    
    # Check if server started
    if ! systemctl --user is-active --quiet ocsp-mpi-lite.service; then
        echo "  ERROR: Server failed to start!"
        journalctl --user -u ocsp-mpi-lite.service -n 20 --no-pager
        results[$mpi_tasks]="ERROR"
        return 1
    fi
    
    # Run test
    echo "  Running load test..."
    python3 "$SCRIPT_DIR/continuous_load.py" --duration $DURATION --threads $THREADS --port $PORT > /tmp/result_${test_name}.log 2>&1
    
    sleep 1
    
    # Extract results
    THRU=$(grep "Throughput:" /tmp/result_${test_name}.log | awk '{print $2}')
    SUCCESS=$(grep "Successful:" /tmp/result_${test_name}.log | awk '{print $2}')
    FAILED=$(grep "Failed:" /tmp/result_${test_name}.log | awk '{print $2}')
    
    if [ -n "$THRU" ]; then
        echo "  Throughput: $THRU req/s"
        echo "  Successful: $SUCCESS"
        echo "  Failed: $FAILED"
        results[$mpi_tasks]=$THRU
    else
        echo "  ERROR: No throughput data"
        results[$mpi_tasks]="ERROR"
    fi
    
    # Stop server using systemd
    systemctl --user stop ocsp-mpi-lite.service 2>/dev/null || true
    sleep 2
    echo ""
}

# Run all tests
test_mpi 2
test_mpi 4
test_mpi 6

# Print results summary
echo "============================================================"
echo "RESULTS SUMMARY"
echo "============================================================"
echo ""
printf "%-15s | %-15s | %-15s\n" "Configuration" "Throughput" "Scaling"
echo "------------------------------------------------------------"

baseline=0
for mpi in 2 4 6; do
    if [ -n "${results[$mpi]}" ] && [ "${results[$mpi]}" != "ERROR" ]; then
        if [ $baseline -eq 0 ]; then
            baseline=$(echo "${results[$mpi]}" | sed 's/req\/s//' | tr -d ' ')
            scaling="1.00x (baseline)"
        else
            current=$(echo "${results[$mpi]}" | sed 's/req\/s//' | tr -d ' ')
            if [ -n "$current" ] && [ "$current" != "0" ]; then
                scale=$(echo "scale=2; $current / $baseline" | bc 2>/dev/null || echo "N/A")
                scaling="${scale}x"
            else
                scaling="N/A"
            fi
        fi
        printf "%-15s | %-15s | %-15s\n" "$mpi MPI × $WORKER_THREADS thread" "${results[$mpi]}" "$scaling"
    else
        printf "%-15s | %-15s | %-15s\n" "$mpi MPI × $WORKER_THREADS thread" "ERROR" "N/A"
    fi
done

echo ""
echo "Test complete!"

# Restore original service configuration (1 MPI process)
echo ""
echo "Restoring original service configuration (1 MPI process)..."
if [ -f "$SERVICE_FILE.backup" ]; then
    cp "$SERVICE_FILE.backup" "$SERVICE_FILE"
    systemctl --user daemon-reload
    echo "Original configuration restored."
else
    # Fallback: manually restore to 1 MPI
    sed -i 's|--mpi [0-9]*|--mpi 1|g' "$SERVICE_FILE"
    systemctl --user daemon-reload
    echo "Configuration restored to 1 MPI process."
fi
