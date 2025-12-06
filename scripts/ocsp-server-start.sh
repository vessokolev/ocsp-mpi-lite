#!/bin/bash
# OCSP Server Start Script
# This script starts the OCSP server with proper environment setup

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# Load virtual environment
export VIRTUAL_ENV=/home/vesso/venv-openmpi-clang
export PATH=$VIRTUAL_ENV/bin:$PATH
export LD_LIBRARY_PATH=$VIRTUAL_ENV/lib:$LD_LIBRARY_PATH

# Default values (can be overridden by environment variables from config file)
MPI_PROCESSES=${MPI_PROCESSES:-1}
PORT=${PORT:-8080}
KEY_SIZE=${KEY_SIZE:-256}
CERT_DIR=${CERT_DIR:-ocsp_certs_256}

# Check if logging should be enabled (from config file)
SERVER_OPTS=()  # Array to collect server options (--enable-logging, etc.)
if [[ "${ENABLE_LOGGING:-0}" == "1" ]]; then
    SERVER_OPTS+=("--enable-logging")
fi

# Re-enable exit on error
set -e

# Parse command line arguments (if provided - otherwise use environment variables from config)
# Note: SERVER_OPTS was already initialized above with --enable-logging if ENABLE_LOGGING=1
# Don't reinitialize - preserve any existing values
while [[ $# -gt 0 ]]; do
    case $1 in
        --mpi)
            MPI_PROCESSES="$2"
            shift 2
            ;;
        --port)
            PORT="$2"
            shift 2
            ;;
        --key-size)
            KEY_SIZE="$2"
            shift 2
            ;;
        --cert-dir)
            CERT_DIR="$2"
            shift 2
            ;;
        --enable-logging|--debug|-d)
            # Pass through to server executable
            SERVER_OPTS+=("$1")
            shift
            ;;
        --help|-h)
            echo "Usage: $0 [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  --mpi N          Number of MPI processes (default: 1)"
            echo "  --port N          Port number (default: 8080)"
            echo "  --key-size N      RSA key size: 2048, 3072, or 4096 (default: 2048)"
            echo "  --cert-dir DIR    Certificate directory (default: ocsp_certs_256)"
            echo "  --enable-logging  Enable request logging"
            echo "  --debug, -d       Enable verbose debug logging"
            echo "  --help, -h        Show this help message"
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            echo "Use --help for usage information"
            exit 1
            ;;
    esac
done

cd "$PROJECT_ROOT"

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

echo "Starting OCSP Server:"
echo "  MPI Processes: $MPI_PROCESSES"
echo "  Port: $PORT"
echo "  Key Size: $KEY_SIZE"
echo "  Cert Dir: $CERT_DIR"
echo ""

# DEBUG: Save options to file for inspection
DEBUG_FILE="$PROJECT_ROOT/bin/debug_options.txt"
{
    echo "=== OCSP Server Start Script Debug ==="
    echo "Timestamp: $(date)"
    echo ""
    echo "Environment Variables:"
    echo "  MPI_PROCESSES=$MPI_PROCESSES"
    echo "  PORT=$PORT"
    echo "  KEY_SIZE=$KEY_SIZE"
    echo "  CERT_DIR=$CERT_DIR"
    echo "  ENABLE_LOGGING=${ENABLE_LOGGING:-not set}"
    echo ""
    echo "SERVER_OPTS array (${#SERVER_OPTS[@]} elements):"
    for i in "${!SERVER_OPTS[@]}"; do
        echo "  [$i]='${SERVER_OPTS[$i]}'"
    done
    echo ""
    echo "Command line arguments passed to script:"
    echo "  Count: $#"
    for arg in "$@"; do
        echo "  '$arg'"
    done
    echo ""
    echo "Final command that will be executed:"
    if [[ -n "$KEY_SIZE" && "$KEY_SIZE" != "256" ]]; then
        echo "  mpirun --oversubscribe -np $MPI_PROCESSES $PROJECT_ROOT/build/ocsp_mpi_server ${SERVER_OPTS[@]} $PORT $KEY_SIZE $CERT_DIR 1"
    else
        echo "  mpirun --oversubscribe -np $MPI_PROCESSES $PROJECT_ROOT/build/ocsp_mpi_server ${SERVER_OPTS[@]} $PORT $CERT_DIR 1"
    fi
    echo ""
    echo "Expanded SERVER_OPTS:"
    printf "  '%s'\n" "${SERVER_OPTS[@]}"
} > "$DEBUG_FILE"

# Key size is optional - server auto-detects from certificate
# Only pass key_size if explicitly provided
# Note: Server uses 1 worker thread per MPI process (std::thread)
# Pass through server options (--enable-logging, --debug, etc.)
if [[ -n "$KEY_SIZE" && "$KEY_SIZE" != "256" ]]; then
    exec mpirun --oversubscribe -np "$MPI_PROCESSES" "$PROJECT_ROOT/build/ocsp_mpi_server" "${SERVER_OPTS[@]}" "$PORT" "$KEY_SIZE" "$CERT_DIR" "1"
else
    # Omit key_size - server will auto-detect from certificate
    exec mpirun --oversubscribe -np "$MPI_PROCESSES" "$PROJECT_ROOT/build/ocsp_mpi_server" "${SERVER_OPTS[@]}" "$PORT" "$CERT_DIR" "1"
fi

