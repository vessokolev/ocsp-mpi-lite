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
CERT_DIR=${CERT_DIR:-}
ISSUERS_DIR=${ISSUERS_DIR:-}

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
        --issuers-dir)
            ISSUERS_DIR="$2"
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
            echo "  --key-size N      ECDSA key size: 256, 384, or 521 (default: 256)"
            echo "  --cert-dir DIR    Certificate directory for single-issuer mode (mutually exclusive with --issuers-dir)"
            echo "  --issuers-dir DIR Directory containing multiple issuer configurations (mutually exclusive with --cert-dir)"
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

# Validate that either --cert-dir or --issuers-dir is provided, but not both
if [[ -n "$CERT_DIR" && -n "$ISSUERS_DIR" ]]; then
    echo "ERROR: --cert-dir and --issuers-dir are mutually exclusive"
    exit 1
fi

if [[ -z "$CERT_DIR" && -z "$ISSUERS_DIR" ]]; then
    # If neither is provided, default to single-issuer mode for backward compatibility
    CERT_DIR="ocsp_certs_256"
    echo "WARNING: Neither --cert-dir nor --issuers-dir provided, defaulting to --cert-dir $CERT_DIR"
fi

# Check if certificate directory or issuers directory exists
if [[ -n "$CERT_DIR" && ! -d "$PROJECT_ROOT/$CERT_DIR" ]]; then
    echo "ERROR: Certificate directory not found: $PROJECT_ROOT/$CERT_DIR"
    exit 1
fi

if [[ -n "$ISSUERS_DIR" ]]; then
    # Check if issuers directory is absolute or relative
    if [[ "$ISSUERS_DIR" = /* ]]; then
        ISSUERS_DIR_ABS="$ISSUERS_DIR"
    else
        ISSUERS_DIR_ABS="$PROJECT_ROOT/$ISSUERS_DIR"
    fi
    if [[ ! -d "$ISSUERS_DIR_ABS" ]]; then
        echo "ERROR: Issuers directory not found: $ISSUERS_DIR_ABS"
        exit 1
    fi
fi

echo "Starting OCSP Server:"
echo "  MPI Processes: $MPI_PROCESSES"
echo "  Port: $PORT"
echo "  Key Size: $KEY_SIZE"
if [[ -n "$CERT_DIR" ]]; then
    echo "  Cert Dir: $CERT_DIR"
else
    echo "  Issuers Dir: $ISSUERS_DIR"
fi
echo ""

# DEBUG: Save options to file for inspection
mkdir -p "$PROJECT_ROOT/bin"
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
    if [[ -n "$ISSUERS_DIR" ]]; then
        if [[ "$ISSUERS_DIR" = /* ]]; then
            ISSUERS_DIR_ARG="$ISSUERS_DIR"
        else
            ISSUERS_DIR_ARG="$PROJECT_ROOT/$ISSUERS_DIR"
        fi
        echo "  mpirun --oversubscribe -np $MPI_PROCESSES $PROJECT_ROOT/build/ocsp_mpi_server ${SERVER_OPTS[@]} --issuers-dir \"$ISSUERS_DIR_ARG\" $PORT $KEY_SIZE 1"
    elif [[ -n "$KEY_SIZE" && "$KEY_SIZE" != "256" ]]; then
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
if [[ -n "$ISSUERS_DIR" ]]; then
    # Multi-issuer mode: use --issuers-dir
    if [[ "$ISSUERS_DIR" = /* ]]; then
        ISSUERS_DIR_ARG="$ISSUERS_DIR"
    else
        ISSUERS_DIR_ARG="$PROJECT_ROOT/$ISSUERS_DIR"
    fi
    if [[ -n "$KEY_SIZE" && "$KEY_SIZE" != "256" ]]; then
        exec mpirun --oversubscribe -np "$MPI_PROCESSES" "$PROJECT_ROOT/build/ocsp_mpi_server" "${SERVER_OPTS[@]}" --issuers-dir "$ISSUERS_DIR_ARG" "$PORT" "$KEY_SIZE" "1"
    else
        exec mpirun --oversubscribe -np "$MPI_PROCESSES" "$PROJECT_ROOT/build/ocsp_mpi_server" "${SERVER_OPTS[@]}" --issuers-dir "$ISSUERS_DIR_ARG" "$PORT" "384" "1"
    fi
elif [[ -n "$KEY_SIZE" && "$KEY_SIZE" != "256" ]]; then
    # Single-issuer mode with explicit key size
    exec mpirun --oversubscribe -np "$MPI_PROCESSES" "$PROJECT_ROOT/build/ocsp_mpi_server" "${SERVER_OPTS[@]}" "$PORT" "$KEY_SIZE" "$CERT_DIR" "1"
else
    # Single-issuer mode: omit key_size - server will auto-detect from certificate
    exec mpirun --oversubscribe -np "$MPI_PROCESSES" "$PROJECT_ROOT/build/ocsp_mpi_server" "${SERVER_OPTS[@]}" "$PORT" "$CERT_DIR" "1"
fi

