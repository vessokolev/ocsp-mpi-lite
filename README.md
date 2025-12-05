# ocsp-mpi-lite - RFC 6960 Compliant OCSP Server

**Version 0.9.2**

High-performance OCSP (Online Certificate Status Protocol) server written in C++20 using OpenSSL, with MPI support for parallelization.

**Copyright (c) 2018-2025 Veselin Kolev**

**Author:** Veselin Kolev  
  - <v.kolev@discoverer.bg>
  - <vlk@lcpe.uni-sofia.bg>
  - <kolev@usc.edu>

**License:** Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

**Note**: This codebase uses C++20 standard features including `std::span` for zero-copy memory views and optimized string operations for improved performance.

## Table of Contents

1. [Features](#features)
2. [Installation](#installation)
   - [Prerequisites](#prerequisites)
   - [Environment Setup](#environment-setup)
   - [Build Steps](#build-steps)
   - [System-Wide Installation](#system-wide-installation)
   - [Time Synchronization](#time-synchronization)
   - [Service User Setup](#service-user-setup)
3. [Usage](#usage)
   - [Basic Usage](#basic-usage)
   - [Command-Line Arguments](#command-line-arguments)
   - [Options](#options)
   - [Examples](#examples)
4. [Systemd Service Management](#systemd-service-management)
   - [Quick Start](#quick-start)
   - [Service Configuration](#service-configuration)
   - [Service Control](#service-control)
   - [Enable on Boot](#enable-on-boot)
   - [Troubleshooting Systemd](#troubleshooting-systemd)
5. [Scripting](#scripting)
   - [Start Script](#start-script)
   - [Control Script](#control-script)
   - [Certificate Generation](#certificate-generation)
6. [Certificate Setup](#certificate-setup)
   - [Generate Test Certificates](#generate-test-certificates)
   - [Certificate Directory Structure](#certificate-directory-structure)
7. [Testing](#testing)
   - [Python Test Client](#python-test-client)
   - [OpenSSL Correctness Test](#openssl-correctness-test)
   - [Using OpenSSL Directly](#using-openssl-directly)
8. [Performance](#performance)
   - [Performance Considerations](#performance-considerations)
   - [RNG Locking Limitation](#rng-locking-limitation)
   - [Performance Test Results](#performance-test-results)
   - [libc++ vs libstdc++ Performance](#libc-vs-libstdc-performance)
   - [Connection Distribution](#connection-distribution)
   - [Threading Architecture](#threading-architecture)
9. [Architecture](#architecture)
   - [Design Overview](#design-overview)
   - [OCSP Response Details](#ocsp-response-details)
10. [CRL Support](#crl-support)
    - [CRL Overview](#crl-overview)
    - [Hot CRL Reload](#hot-crl-reload)
    - [CRL Reload Usage](#crl-reload-usage)
    - [CRL Reload Implementation](#crl-reload-implementation)
    - [CRL Reload Troubleshooting](#crl-reload-troubleshooting)
11. [X-Real-IP Support](#x-real-ip-support)
    - [Overview](#overview)
    - [Implementation Details](#implementation-details)
    - [Security Considerations](#security-considerations)
    - [Usage Examples](#usage-examples)
    - [Testing](#testing-1)
12. [Logging](#logging)
    - [Overview](#logging-overview)
    - [Enabling and Disabling Logging](#enabling-and-disabling-logging)
    - [Log Format and Structured Fields](#log-format-and-structured-fields)
    - [Viewing Logs](#viewing-logs)
    - [Performance Considerations](#logging-performance-considerations)
13. [Troubleshooting](#troubleshooting)
    - [Server Won't Start](#server-wont-start)
    - [OCSP Responses Fail Verification](#ocsp-responses-fail-verification)
    - [Performance Issues](#performance-issues)
13. [Future Plans](#future-plans)
    - [Hardware Acceleration for ECDSA Signing](#hardware-acceleration-for-ecdsa-signing)
    - [Post-Quantum Cryptography Support](#post-quantum-cryptography-support)
    - [Virtual OCSP Hosting](#virtual-ocsp-hosting)
    - [Containerization Support](#containerization-support)
    - [Virtual OCSP Hosting](#virtual-ocsp-hosting)
    - [Containerization Support](#containerization-support)
14. [License](#license)
15. [References](#references)

---

## About

ocsp-mpi-lite is a high-performance, production-ready OCSP (Online Certificate Status Protocol) server implementation designed to handle large-scale certificate validation requests efficiently. The server is fully compliant with RFC 6960 and provides real-time certificate revocation status information for X.509 certificate infrastructures.

**Important:** This server uses **ECDSA (Elliptic Curve Digital Signature Algorithm) exclusively** for signing OCSP responses. RSA is not supported. The server supports ECDSA with P-256, P-384, and P-521 curves.

**SECURITY WARNING**: **256-bit ECDSA (P-256) must NOT be used in production deployments.** 256-bit ECDSA is provided for testing purposes only. **For production use, at least 384-bit ECDSA (P-384) must be deployed** for the OCSP responder certificate. P-384 is the recommended default for production OCSP responder certificates.

The primary design goal of this project was to address the performance bottleneck inherent in ECDSA signing operations in OCSP servers. Unlike HTTPS, where ECDSA signing load is distributed across many clients (each client verifies one signature), OCSP presents a fundamentally different challenge: the server acts as a **massive centralized signing client** that must perform ECDSA signing for every single OCSP response. This concentration of signing operations creates a severe bottleneck that cannot be solved by traditional single-threaded or even multi-threaded architectures.

To overcome this challenge, ocsp-mpi-lite leverages MPI (Message Passing Interface) to distribute signing operations across multiple independent ranks, each running on a separate CPU core. Each MPI rank maintains its own RNG (Random Number Generator) instance and signing processor, eliminating contention and enabling true parallel ECDSA signing. This architecture allows the server to scale signing throughput linearly with the number of available CPU cores, transforming what would be a serial bottleneck into a parallel operation. The MPI-based approach is particularly well-suited for OCSP because it addresses the centralized signing workload that is inherent to the OCSP responder role.

The server uses OpenSSL's `OCSP_basic_sign()` function for signing OCSP responses. OpenSSL provides several parallelism options (async jobs, context reuse), but these are not utilized in this implementation. Async jobs are designed for hardware acceleration (HSMs, QAT) and would add overhead for software ECDSA operations. Context reuse would require major refactoring to replace `OCSP_basic_sign()` with manual signing using lower-level EVP APIs, which would introduce complexity and potential bugs for minimal performance gain. OpenSSL 3.0+ is thread-safe and internally optimizes context management, making the current approach optimal for production use. For detailed analysis of OpenSSL parallelism options and why they are not used, see [Appendix A: OpenSSL Embedded Parallelism Analysis](#appendix-a-openssl-embedded-parallelism-analysis).

The project was conceived to address the need for scalable OCSP services in high-performance computing environments and enterprise PKI deployments. Unlike traditional OCSP servers that may struggle under heavy load, ocsp-mpi-lite's MPI-based architecture enables it to handle thousands of requests per second while maintaining low latency, even when using computationally expensive ECDSA signatures.

The implementation emphasizes correctness and standards compliance. All OCSP responses are validated against OpenSSL's own OCSP client, ensuring interoperability with existing PKI infrastructure. Key architectural decisions include the use of C++20 for modern language features that improve both code quality and performance, the adoption of libc++ for optimal compatibility with clang++, and the implementation of hot CRL (Certificate Revocation List) reload capabilities that allow certificate revocation updates without service interruption. The server is designed to run as an unprivileged user, following security best practices for production deployments.

The codebase has been developed and refined over several years, starting from initial prototypes at the University of Southern California, through beta implementations at Sofia University, to its final production-ready form at the Discoverer Petascale Supercomputer facility. Throughout this development process, the focus has been on creating a robust, maintainable, and performant solution that can serve as a reliable component in critical PKI infrastructures.

---

## Features

- **RFC 6960 Compliant**: Full OCSP responder implementation
- **ECDSA Only**: Exclusively uses ECDSA for signing (P-256, P-384, P-521 curves); RSA is not supported
- **Security**: **256-bit ECDSA (P-256) is for testing only** - Production deployments **must** use at least 384-bit ECDSA (P-384)
- **Multi-Issuer Support**: Serve multiple Certificate Authorities from a single server instance with automatic issuer matching
- **MPI-Based Parallel ECDSA Signing**: Multiple MPI ranks, each with independent RNG and signing processor, for scalable ECDSA performance
- **CRL-based Revocation**: Reads Certificate Revocation Lists (CRL) for revocation checking
- **Hot CRL Reload**: Zero-downtime CRL updates via SIGHUP signal (keys and certificates require server restart)
- **Certificate Chain Support**: Includes full certificate chain in responses
- **Nonce Enforcement**: Copies nonce from request to response for security
- **High Performance**: MPI for multiprocessing with optimized CRL hash map lookups
- **X-Real-IP Support**: Reads X-Real-IP header from reverse proxies
- **Validatable**: Responses can be verified with `openssl ocsp -verify`
- **Link Time Optimization (LTO)**: Full LTO enabled for maximum performance
- **libc++ Support**: Uses LLVM's C++ standard library when available

---

## Installation

### Prerequisites

- **OpenSSL**: Version **3.6.0 or higher** (tested with OpenSSL 3.6.0) - Required for OCSP and ECDSA support
- **MPI**: **Open MPI 5.0 or higher** (tested with Open MPI 5.0.8)
- **CMake**: Version 3.15 or later
- **C++20 Compiler**: **clang++** Version **21.0 or higher** (tested with clang++ 21.1.6)
- **libc++**: LLVM C++ standard library version **21.0 or higher** - **Required when using clang++**
- **libcxx-headers**: Header files for libc++ version **21.0 or higher** - **Required when using clang++**
- **lld**: LLVM linker version **21.0 or higher** (recommended for faster linking with LTO)

### Environment Setup

**Production Setup (Recommended):**

For production deployments, create a dedicated environment directory and install packages using sudo:

```bash
# Create production environment directory
sudo mkdir -p /opt/ocsp_env

# Install required packages using --prefix (requires sudo)
sudo conda install --prefix=/opt/ocsp_env -c conda-forge \
    clangxx \
    openmpi \
    cmake \
    libcxx \
    libcxx-headers \
    lld

# Load the environment variables
export VIRTUAL_ENV=/opt/ocsp_env
export PATH=$VIRTUAL_ENV/bin:${PATH}
export LD_LIBRARY_PATH=$VIRTUAL_ENV/lib:${LD_LIBRARY_PATH}
```

**Development Setup:**

For development, install required dependencies in your conda environment using `--prefix`:

```bash
# Set your virtual environment path
export VIRTUAL_ENV=/path/to/your/conda/env

# Install required packages using --prefix
conda install --prefix=$VIRTUAL_ENV -c conda-forge \
    clangxx \
    openmpi \
    cmake \
    libcxx \
    libcxx-headers \
    lld

# Load the environment variables
export PATH=$VIRTUAL_ENV/bin:${PATH}
export LD_LIBRARY_PATH=$VIRTUAL_ENV/lib:${LD_LIBRARY_PATH}
```

**Load the virtual environment** (if using a pre-configured environment):

```bash
export VIRTUAL_ENV=/home/vesso/venv-openmpi-clang
export PATH=$VIRTUAL_ENV/bin:${PATH}
export LD_LIBRARY_PATH=$VIRTUAL_ENV/lib:${LD_LIBRARY_PATH}
```

**Important**: The packages listed above include `libcxx` and `libcxx-headers`, which are required when using clang++. The build system will automatically detect and use libc++ if available. If libc++ is not available, the build system will fall back to the default C++ standard library (libstdc++), but libc++ is recommended for optimal performance with clang++.

### Build Steps

**Build Features:**
- **LTO (Link Time Optimization)**: Enabled with `-flto=full` and `-flto=jobserver`
- **lld linker**: Automatically used when available for faster LTO linking
- **libc++**: Automatically detected and used when available

### Build and Installation

**Development Build:**

```bash
# Configure and build
cmake -B build -DCMAKE_CXX_COMPILER=clang++
cmake --build build
```

The executable will be created as `build/ocsp_mpi_server`.

**System-Wide Installation:**

For production installations where the conda environment is in `/opt/ocsp_env`, install the server to a versioned directory:

```bash
# Configure with install prefix (defaults to /opt/ocsp-mpi-lite-0.9.2)
cmake -B build -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_INSTALL_PREFIX=/opt/ocsp-mpi-lite-0.9.2

# Build
cmake --build build

# Install
cmake --install build
```

This installs to versioned directory with the following structure (following Linux FHS):

```
/opt/ocsp-mpi-lite-0.9.2/
├── bin/
│   ├── ocsp_mpi_server          # Main executable
│   ├── ocsp-server-start.sh      # Start script
│   ├── ocsp-server-ctl.sh        # Control script (user service)
│   ├── generate_test_certs.sh    # Certificate generation script
│   ├── validate_crl.py            # CRL validation script
│   └── validate_certificates.py   # Certificate and key validation script
└── share/
    └── doc/
        └── ocsp-mpi-lite/
            ├── README.md         # This file
            ├── LICENSE           # Apache License 2.0
            ├── NOTICE            # Copyright notice
            ├── test_ocsp_client.py              # Python test client
            ├── test_ocsp_correctness_openssl.py # OpenSSL correctness test
            ├── test_x_real_ip.py                # X-Real-IP header test
            ├── test_hot_reload_crl_and_certs.py # Hot reload test
            ├── test_256bit_keys.sh              # 256-bit ECDSA key test
            ├── test_cpp17_vs_cpp20_performance.sh # C++17 vs C++20 performance test
            ├── test_libcxx_performance.sh        # libc++ performance test
            ├── test_mpi_1thread.sh              # Single-threaded MPI test
            ├── test_mpi_scaling.sh               # MPI scaling test
            ├── test_mpi_scaling_2_4_6.sh         # MPI scaling with 2, 4, 6 processes
            ├── test_mpi_2_4_6_384bit.sh          # MPI performance test with 384-bit ECDSA
            ├── test_ocsp_simple.sh               # Simple OCSP test
            └── test_performance_restore.sh       # Performance restore test
```

**Installed Components:**
- **Executable**: `/opt/ocsp-mpi-lite-0.9.2/bin/ocsp_mpi_server` - Main OCSP server binary
- **Scripts**: `/opt/ocsp-mpi-lite-0.9.2/bin/` - Start, control, and certificate generation scripts
- **Test Scripts**: `/opt/ocsp-mpi-lite-0.9.2/share/doc/ocsp-mpi-lite/` - Python and shell test scripts
- **Documentation**: `/opt/ocsp-mpi-lite-0.9.2/share/doc/ocsp-mpi-lite/` - README, LICENSE, and NOTICE files

**Create symlink for systemd:**

After installation, create a symlink so systemd can use the unversioned path:

```bash
# Create symlink from unversioned to versioned directory
sudo ln -sf /opt/ocsp-mpi-lite-0.9.2 /opt/ocsp-mpi-lite
```

This allows systemd service files to reference `/opt/ocsp-mpi-lite` without needing version updates. When upgrading to a new version, update the symlink to point to the new versioned directory.

**Note**: The server executable will use the conda environment at `/opt/ocsp_env` (configured via systemd service file environment variables).

### Time Synchronization

Accurate system time is critical for OCSP server operation, particularly for audit log analysis and security event correlation. Under high load conditions, the system clock can become undisciplined, leading to time drift that affects log timestamps and analysis.

**The Problem with NTP Under High Load:**

- **Clock Discipline Issues**: High CPU load can cause the system clock to drift significantly, even with NTP synchronization enforced
- **Insufficient Compensation**: Standard NTP clients may not adequately compensate for clock deviations under sustained heavy load
- **Impact on Operations**: While OCSP does not require PKI Timestamping precision, accurate time is essential for:
  - Audit log integrity and chronological analysis
  - Security event correlation and forensics
  - Compliance reporting and time-based queries
  - Troubleshooting and performance analysis

**Recommendation: Use PTP (Precision Time Protocol)**

For production deployments, especially those expecting heavy load, **PTP (IEEE 1588)** is strongly recommended over NTP:

- **Hardware Timestamping**: PTP can leverage hardware timestamping capabilities in network interfaces for sub-microsecond accuracy
- **Better Under Load**: PTP is designed to maintain time discipline even under high system load
- **Fabric Integration**: PTP can be deployed across the network fabric, providing synchronized time to all nodes
- **Grandmaster Clock**: Use a dedicated PTP grandmaster clock or stratum-1 time source for the network fabric

**PTP Installation and Systemd Integration:**

The `linuxptp` package provides systemd service integration with multiple daemons:

```bash
# Install PTP package
sudo dnf install linuxptp
```

**Package Components:**
- **ptp4l**: PTP daemon for clock synchronization
- **phc2sys**: Synchronizes system clock with PTP hardware clock
- **timemaster**: Coordinates multiple time sources
- **Systemd services**: `ptp4l.service`, `phc2sys.service`, `timemaster.service`
- **Configuration files**: `/etc/ptp4l.conf`, `/etc/sysconfig/ptp4l`, `/etc/sysconfig/phc2sys`, `/etc/timemaster.conf`

**Note on Configuration:**

PTP configuration is complex and depends on your network infrastructure, hardware capabilities, and PTP profile requirements. The `linuxptp` package includes example configurations in `/usr/share/doc/linuxptp/configs/` for various scenarios (G.8275.1, G.8275.2, automotive, etc.). 

**Important**: This documentation does not provide a complete PTP setup guide. Proper PTP configuration requires:
- Understanding your network topology and PTP profile requirements
- Configuring network interfaces for hardware timestamping (if supported)
- Coordinating multiple PTP daemons (ptp4l, phc2sys, timemaster)
- Setting up PTP grandmaster clocks or boundary clocks in your network fabric
- Testing and validating synchronization accuracy

**Verification:**

```bash
# Check system time synchronization status
timedatectl status

# Monitor PTP synchronization (if ptp4l is running)
sudo pmc -u -b 0 'GET CURRENT_DATA_SET'

# Check PTP daemon status
sudo systemctl status ptp4l
sudo systemctl status phc2sys
```

**Note**: If PTP is not available or not properly configured, ensure NTP is properly configured with multiple time sources and monitor clock drift regularly. However, for high-load production environments, properly configured PTP is the recommended solution for maintaining accurate time synchronization.

### Service User Setup

For production deployments, create a dedicated user to run the OCSP server service:

**Create Service User:**

```bash
# Create system user (no login shell, no home directory)
sudo useradd -r -s /bin/false -d /var/lib/ocsp-mpi-lite ocsp-mpi-lite

# Or create regular user with home directory (if needed)
sudo useradd -m -s /bin/bash ocsp-mpi-lite
```

**Set Up Permissions:**

```bash
# Create directories for certificates and logs
sudo mkdir -p /etc/ocsp-mpi-lite
sudo mkdir -p /var/lib/ocsp-mpi-lite
sudo mkdir -p /var/log/ocsp-mpi-lite

# Set ownership
sudo chown -R ocsp-mpi-lite:ocsp-mpi-lite /etc/ocsp-mpi-lite
sudo chown -R ocsp-mpi-lite:ocsp-mpi-lite /var/lib/ocsp-mpi-lite
sudo chown -R ocsp-mpi-lite:ocsp-mpi-lite /var/log/ocsp-mpi-lite

# Set permissions (certificates should be readable only by service user)
sudo chmod 700 /etc/ocsp-mpi-lite
sudo chmod 755 /var/lib/ocsp-mpi-lite
sudo chmod 755 /var/log/ocsp-mpi-lite
```

**Install as Service User:**

```bash
# Switch to service user
sudo -u ocsp-server bash

# Set up environment
export VIRTUAL_ENV=/path/to/venv-openmpi-clang
export PATH=$VIRTUAL_ENV/bin:$PATH
export LD_LIBRARY_PATH=$VIRTUAL_ENV/lib:$LD_LIBRARY_PATH

# Build and install
cd /path/to/interpred-13
cmake -B build -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_INSTALL_PREFIX=/usr/local
cmake --build build
sudo cmake --install build
```

**Configure Systemd Service:**

For system-wide service (not user service), create the configuration file `/etc/sysconfig/ocsp-mpi-lite`:

```bash
# Environment variables
VIRTUAL_ENV=/opt/ocsp_env
PATH=/opt/ocsp_env/bin:/usr/local/bin:/usr/bin:/bin
LD_LIBRARY_PATH=/opt/ocsp_env/lib
TZ=UTC

# Service start options
# Note: Request logging is disabled by default for performance. 
# Add --enable-logging to enable at startup, or toggle at runtime via SIGUSR2

# Single-issuer mode (backward compatible)
OPTIONS="--mpi 6 --port 8080 --cert-dir ocsp_certs_384"

# Multi-issuer mode (alternative configuration)
# OPTIONS="--mpi 6 --port 8080 --issuers-dir /etc/ocsp-mpi-lite/issuers"
```

Then create `/etc/systemd/system/ocsp-mpi-lite.service`:

```ini
[Unit]
Description=ocsp-mpi-lite - OCSP Server
After=network.target

[Service]
Type=simple
User=ocsp-mpi-lite
Group=ocsp-mpi-lite
WorkingDirectory=/var/lib/ocsp-mpi-lite
EnvironmentFile=/etc/sysconfig/ocsp-mpi-lite
ExecStart=/opt/ocsp-mpi-lite/bin/ocsp-server-start.sh ${OPTIONS}
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=ocsp-mpi-lite
ExecReload=/bin/kill -HUP $MAINPID
ExecReload=/bin/kill -USR1 $MAINPID
ExecReload=/bin/kill -USR2 $MAINPID
ExecReload=/bin/kill -USR2 $MAINPID

# Security settings
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/ocsp-mpi-lite /var/log/ocsp-mpi-lite

[Install]
WantedBy=multi-user.target
```

Then enable and start:

```bash
sudo systemctl daemon-reload
sudo systemctl enable ocsp-mpi-lite
sudo systemctl start ocsp-mpi-lite
```

---

## Usage

**The server is designed to be run as a systemd service.** Direct execution via `mpirun` is only recommended for development and testing purposes.

### Running via Systemd (Recommended for Production)

See the [Systemd Service Management](#systemd-service-management) section below for complete instructions on running the server as a service. This is the recommended approach for production deployments.

### Direct Execution (Development/Testing Only)

For development or testing, you can run the server directly:

```bash
mpirun --oversubscribe -np 6 ./build/ocsp_mpi_server [port] [cert_dir] [num_threads]
```

**Command-Line Arguments (Positional):**

- `bind_addresses`: Comma-separated list of IP addresses to bind to (IPv4 and/or IPv6). Examples: `"192.168.1.100,2001:db8::1"`, `"127.0.0.1"`, `"::1"`. Default: `"0.0.0.0,::"` (all interfaces)
- `port`: Port number (default: 8080)
- `key_size`: ECDSA key size: 256, 384, or 521 (default: 384 for OCSP responder)
- `cert_dir`: Certificate directory (required)
- `num_threads`: Number of worker threads per MPI rank (default: 1)

**Command-Line Options:**

- `--debug, -d`: Enable verbose request logging (can be toggled at runtime via SIGUSR2)
- `--enable-logging`: Enable request logging at startup (default: disabled for performance)
- `--cert-dir DIR`: Certificate directory for single-issuer mode (mutually exclusive with `--issuers-dir`)
- `--issuers-dir DIR`: Directory containing multiple issuer configurations (mutually exclusive with `--cert-dir`)
- `--key FILE`: Private key file in PEM format (single-issuer mode only; overrides `cert_dir/ocsp_responder_key.pem`)
- `--cert FILE`: OCSP responder certificate file in PEM format (single-issuer mode only; overrides `cert_dir/ocsp_responder_cert.pem`)
- `--chain FILE`: Certificate chain file in PEM format (single-issuer mode only; overrides `cert_dir/ocsp_chain.pem`)
- `--crl FILE`: CRL file in PEM format (single-issuer mode only; overrides `cert_dir/crl.pem`)

**Note:** The `--key`, `--cert`, `--chain`, and `--crl` options only apply to single-issuer mode. In multi-issuer mode (when using `--issuers-dir`), each issuer's files are automatically loaded from `issuers_dir/issuer_name/` directory. Each issuer directory must contain `ocsp_responder_key.pem`, `ocsp_responder_cert.pem`, `ocsp_chain.pem`, and `crl.pem`. There is no need for a separate `--crl-dir` option because CRLs are already organized per issuer in the directory structure.
- `--help, -h, -?`: Display help message and exit

**Example:**
```bash
# Run with 2 MPI ranks for testing (using positional arguments)
# NOTE: ocsp_certs_256 is for testing only - production must use 384-bit or higher
mpirun --oversubscribe -np 2 ./build/ocsp_mpi_server 8080 ocsp_certs_256 1

# Run with custom bind addresses and options
mpirun --oversubscribe -np 2 ./build/ocsp_mpi_server "127.0.0.1,::1" 8080 384 ocsp_certs_384 1 --enable-logging

# Run with explicit file paths
mpirun --oversubscribe -np 2 ./build/ocsp_mpi_server --key /path/to/key.pem --cert /path/to/cert.pem --chain /path/to/chain.pem --crl /path/to/crl.pem

# Run in multi-issuer mode
mpirun --oversubscribe -np 2 ./build/ocsp_mpi_server --issuers-dir /etc/ocsp-mpi-lite/issuers 8080 384 1
```

**Note:** For production deployments, always use systemd service management as described in the [Systemd Service Management](#systemd-service-management) section.

---

## Systemd Service Management

### Production (System-Wide Service)

For production deployments, use the system-wide service.

**Start the server:**
```bash
sudo systemctl start ocsp-mpi-lite
```

**Stop the server:**
```bash
sudo systemctl stop ocsp-mpi-lite
```

**Check status:**
```bash
sudo systemctl status ocsp-mpi-lite
```

**View logs:**
```bash
sudo journalctl -u ocsp-mpi-lite -f
```

**Restart the server:**
```bash
sudo systemctl restart ocsp-mpi-lite
```

**Reload CRL (hot reload, no restart required):**
```bash
sudo systemctl kill -s HUP ocsp-mpi-lite
```

**Reload certificates/keys (hot reload, no restart required):**
```bash
sudo systemctl kill -s USR1 ocsp-mpi-lite
```

**Toggle request logging (enable/disable at runtime, no restart required):**
```bash
sudo systemctl kill -s USR2 ocsp-mpi-lite
```

**Note:** Request logging is disabled by default to reduce I/O overhead under high load. Enable it at startup with `--enable-logging` or toggle it at runtime with SIGUSR2.

**Signal Handling:**

The server responds to the following signals for runtime control (no restart required):

- **SIGHUP**: Hot reload CRL (Certificate Revocation List) - reloads `crl.pem` from the certificate directory (single-issuer) or all CRLs from all issuer directories (multi-issuer)
- **SIGUSR1**: Hot reload certificates and keys - reloads responder certificate, private key, and certificate chain for single-issuer mode, or all certificates and keys for all issuers in multi-issuer mode
- **SIGUSR2**: Toggle request logging - enables/disables request logging at runtime (useful for performance tuning)

**Note:** Only CRL supports hot reload. Certificate and key reload via SIGUSR1 is implemented but requires careful testing in production. For production deployments, it's recommended to restart the service when updating certificates or keys. In multi-issuer mode, SIGHUP reloads all CRLs for all issuers, and SIGUSR1 reloads all certificates and keys for all issuers.

**Enable on boot:**
```bash
sudo systemctl enable ocsp-mpi-lite
```

**Disable on boot:**
```bash
sudo systemctl disable ocsp-mpi-lite
```

**Modifying Configuration:**

Edit the configuration file:
```bash
sudo nano /etc/sysconfig/ocsp-mpi-lite
```

Update the `OPTIONS` variable. For single-issuer mode:
```bash
OPTIONS="--mpi 6 --port 8080 --cert-dir ocsp_certs_384"
```

For multi-issuer mode:
```bash
OPTIONS="--mpi 6 --port 8080 --issuers-dir /etc/ocsp-mpi-lite/issuers"
```

Then reload and restart:
```bash
sudo systemctl daemon-reload
sudo systemctl restart ocsp-mpi-lite
```

**Note:** `--cert-dir` and `--issuers-dir` are mutually exclusive. Use `--cert-dir` for single-issuer mode and `--issuers-dir` for multi-issuer mode.

### Development (User Service)

For development and testing, you can use a user service.

**Start the server:**
```bash
systemctl --user start ocsp-mpi-lite
```

**Stop the server:**
```bash
systemctl --user stop ocsp-mpi-lite
```

**Check status:**
```bash
systemctl --user status ocsp-mpi-lite
```

**View logs:**
```bash
# Follow logs in real-time
journalctl --user-unit ocsp-mpi-lite -f

# View recent logs
journalctl --user-unit ocsp-mpi-lite -n 50

# View logs since a specific time
journalctl --user-unit ocsp-mpi-lite --since "10 minutes ago"

# View structured logs in JSON format
journalctl --user-unit ocsp-mpi-lite -o json-pretty

# Filter logs by field (e.g., specific request ID or client IP)
journalctl --user-unit ocsp-mpi-lite -o json-pretty | grep "OCSP_REQ_ID"
```

**Restart the server:**
```bash
systemctl --user restart ocsp-mpi-lite
```

**Reload CRL (hot reload, no restart required):**
```bash
systemctl --user kill -s HUP ocsp-mpi-lite
```

**Reload certificates/keys (hot reload, no restart required):**
```bash
systemctl --user kill -s USR1 ocsp-mpi-lite
```

**Enable on login:**
```bash
systemctl --user enable ocsp-mpi-lite
```

**Disable on login:**
```bash
systemctl --user disable ocsp-mpi-lite
```

**Service Configuration:**

The user service file is located at: `~/.config/systemd/user/ocsp-mpi-lite.service`

**Create the service file:**

Create the directory and service file:
```bash
mkdir -p ~/.config/systemd/user
nano ~/.config/systemd/user/ocsp-mpi-lite.service
```

**Example service file for single-issuer mode:**

```ini
[Unit]
Description=ocsp-mpi-lite - OCSP Server
After=network.target

[Service]
Type=simple
WorkingDirectory=/path/to/ocsp-mpi-lite
Environment="VIRTUAL_ENV=/path/to/virt-env-1"
Environment="PATH=/path/to/virt-env-1/bin:/usr/local/bin:/usr/bin:/bin"
Environment="LD_LIBRARY_PATH=/path/to/virt-env-1/lib"
Environment="TZ=UTC"
ExecStart=/path/to/ocsp-mpi-lite/scripts/ocsp-server-start.sh --mpi 1 --port 8080 --cert-dir /path/to/ocsp_certs_384
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=ocsp-mpi-lite
ExecReload=/bin/kill -HUP $MAINPID
ExecReload=/bin/kill -USR1 $MAINPID
ExecReload=/bin/kill -USR2 $MAINPID

[Install]
WantedBy=default.target
```

**Example service file for multi-issuer mode:**

```ini
[Unit]
Description=ocsp-mpi-lite - OCSP Server (Multi-Issuer Mode)
After=network.target

[Service]
Type=simple
WorkingDirectory=/path/to/ocsp-mpi-lite
Environment="VIRTUAL_ENV=/path/to/virt-env-1"
Environment="PATH=/path/to/virt-env-1/bin:/usr/local/bin:/usr/bin:/bin"
Environment="LD_LIBRARY_PATH=/path/to/virt-env-1/lib"
Environment="TZ=UTC"
ExecStart=/path/to/ocsp-mpi-lite/scripts/ocsp-server-start.sh --mpi 1 --port 8080 --issuers-dir /path/to/issuers
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=ocsp-mpi-lite
ExecReload=/bin/kill -HUP $MAINPID
ExecReload=/bin/kill -USR1 $MAINPID
ExecReload=/bin/kill -USR2 $MAINPID

[Install]
WantedBy=default.target
```

**Important configuration notes:**

- Replace `/path/to/ocsp-mpi-lite` with the actual path to your ocsp-mpi-lite installation
- Replace `/path/to/virt-env-1` with the actual path to your virtual environment
- For single-issuer mode: use `--cert-dir /path/to/cert_dir`
- For multi-issuer mode: use `--issuers-dir /path/to/issuers_dir`
- Adjust `--mpi N` to set the number of MPI processes
- Adjust `--port N` to set the port number

**After creating or modifying the service file:**

```bash
systemctl --user daemon-reload
systemctl --user restart ocsp-mpi-lite
```

**Verify the service is running:**

```bash
# Check service status
systemctl --user status ocsp-mpi-lite

# Check if port is listening
ss -tlnp | grep 8080

# View recent logs to verify issuers loaded correctly
journalctl --user-unit ocsp-mpi-lite -n 30 | grep -E "Loaded issuer|Server started|Error"
```

**Switching between single-issuer and multi-issuer modes:**

1. Edit the service file: `nano ~/.config/systemd/user/ocsp-mpi-lite.service`
2. Modify the `ExecStart` line:
   - Single-issuer: `--cert-dir /path/to/cert_dir`
   - Multi-issuer: `--issuers-dir /path/to/issuers_dir`
3. Reload and restart:
   ```bash
   systemctl --user daemon-reload
   systemctl --user restart ocsp-mpi-lite
   ```

### Troubleshooting Systemd

**Check if service is running:**
```bash
systemctl --user status ocsp-mpi-lite.service
```

**Check if port is listening:**
```bash
ss -tlnp | grep 8080
```

**View service logs:**
```bash
journalctl --user -u ocsp-mpi-lite.service -n 100
```

**Manual start (for debugging):**
```bash
cd /home/vesso/tmp/interpred-13
export VIRTUAL_ENV=/home/vesso/venv-openmpi-clang
export PATH=$VIRTUAL_ENV/bin:$PATH
export LD_LIBRARY_PATH=$VIRTUAL_ENV/lib:$LD_LIBRARY_PATH
./bin/ocsp-server-start.sh --mpi 2 --port 8080 --cert-dir ocsp_certs_256
```

---

## Scripting

**Note:** The Start and Control scripts are provided to support systemd service management. The server is designed to run as a systemd service, and these scripts facilitate that deployment model.

### Start Script

The start script (`ocsp-server-start.sh`) is used by systemd service files to launch the OCSP server with proper environment setup. It can also be used manually for development and testing:

```bash
./bin/ocsp-server-start.sh --mpi 2 --port 8080 --cert-dir ocsp_certs_256
```

**Purpose:** This script sets up the environment (virtual environment, PATH, LD_LIBRARY_PATH) and launches the server via `mpirun`. It is primarily intended to be called by systemd service files, but can be used directly for manual testing.

**Available Options:**
- `--mpi N` - Number of MPI ranks (default: 1)
- `--port N` - Port number (default: 8080)
- `--cert-dir DIR` - Certificate directory (required)
- `--oversubscribe` - Allow more MPI ranks than CPU cores
- `--enable-logging` - Enable request logging at startup
- `--debug, -d` - Enable verbose debug logging

**Note:** In production, the server should be managed via systemd rather than running this script directly.

### Control Script

The control script (`ocsp-server-ctl.sh`) provides a convenient interface for managing the systemd user service. **Use this script when the server is running as a user service (user environment).**

```bash
./bin/ocsp-server-ctl.sh [command]
```

**When to use:**
- **User service**: If the server is running as a user service (via `systemctl --user`), use this control script for convenience
- **System-wide service**: For system-wide services (via `systemctl`), use `systemctl` commands directly (e.g., `sudo systemctl start ocsp-mpi-lite`)

**Commands:**
- `start` - Start the server
- `stop` - Stop the server
- `restart` - Restart the server
- `status` - Show service status
- `logs` - Follow service logs (Ctrl+C to exit)
- `enable` - Enable service to start on login
- `disable` - Disable service from starting on login
- `reload` - Reload systemd configuration

---

## Certificate Setup

**PRODUCTION SECURITY REQUIREMENT**: **256-bit ECDSA certificates must NOT be used in production.** The 256-bit ECDSA key size is provided for testing and development purposes only. **All production deployments must use at least 384-bit ECDSA (P-384) for the OCSP responder certificate.** This requirement ensures adequate cryptographic security for production PKI infrastructures.

### Certificate Directory Structure (Single-Issuer Mode)

```
ocsp_certs/
├── root_ca_key.pem          # Root CA private key
├── root_ca_cert.pem         # Root CA certificate
├── sub_ca_key.pem           # Sub-CA private key
├── sub_ca_cert.pem          # Sub-CA certificate
├── ocsp_responder_key.pem   # OCSP responder private key
├── ocsp_responder_cert.pem  # OCSP responder certificate
├── ocsp_chain.pem           # Certificate chain (Sub-CA, Root CA)
├── crl.pem                  # Certificate Revocation List
├── user1_cert.pem           # Test certificate (valid)
├── user2_cert.pem           # Test certificate (valid)
└── user3_revoked_cert.pem   # Test certificate (revoked)
```

### Multi-Issuer Support

The server supports serving OCSP responses for multiple Certificate Authorities (CAs) from a single instance. In multi-issuer mode, the server automatically matches each OCSP request to the appropriate issuer's CRL and responder certificate based on the issuer name hash extracted from the OCSP_CERTID.

**Configuration Structure:**

```
issuers_dir/
├── issuer1/
│   ├── ocsp_responder_key.pem
│   ├── ocsp_responder_cert.pem
│   ├── ocsp_chain.pem
│   └── crl.pem
├── issuer2/
│   ├── ocsp_responder_key.pem
│   ├── ocsp_responder_cert.pem
│   ├── ocsp_chain.pem
│   └── crl.pem
└── ...
```

Each subdirectory represents one issuer configuration. The server loads all subdirectories and matches requests to issuers by comparing the issuer name hash from the OCSP_CERTID with the CRL issuer name hash computed from each CRL.

**CRL Organization:**

In multi-issuer mode, CRLs are automatically loaded from each issuer's directory (`issuers_dir/issuer_name/crl.pem`). There is no need for a separate `--crl-dir` option or `--crl FILE` option because:
- Each issuer has its own CRL in its directory
- The server automatically discovers and loads all CRLs when loading issuer configurations
- CRLs are organized per issuer, matching the certificate and key organization

The `--crl FILE` option only applies to single-issuer mode and is mutually exclusive with `--issuers-dir`.

**Issuer Matching:**

1. Server extracts issuer name hash from OCSP_CERTID in the request
2. Server matches this hash to the CRL issuer name hash of each configured issuer
3. If a match is found, the server uses that issuer's CRL and responder certificate
4. If no match is found, the certificate is assumed to be self-signed (Root CA) and marked as GOOD

**Self-Signed Certificate Handling:**

Root CA certificates are self-signed and don't have an issuer in the CRL map. When the server receives a request for such a certificate, it:
- Sets the status to GOOD (Root CAs are trust anchors)
- Skips CRL lookup
- Uses the default issuer's responder certificate for signing the response

**Hot Reload:**

In multi-issuer mode, `SIGHUP` reloads all CRLs for all issuers, and `SIGUSR1` reloads certificates and keys for all issuers.

---

## Testing

### Certificate Generation for Testing

Before running tests, you need to generate test certificates. A script is provided for this purpose:

```bash
./bin/generate_test_certs.sh [cert_dir] [key_size]
```

**Arguments:**
- `cert_dir`: Directory to create certificates in (default: `ocsp_certs_256`)
- `key_size`: ECDSA key size: 256, 384, or 521 (default: 256)

**IMPORTANT**: The default key size of 256 bits is **for testing only**. When generating certificates for production testing or evaluation, always use `key_size=384` or higher.

**What it creates:**
- Root CA certificate and key
- Sub-CA certificate and key
- OCSP responder certificate and key (with all required X.509v3 extensions)
- Certificate chain file
- Test certificates (valid and revoked)
- CRL file with revoked certificates

**OCSP Responder Certificate Extensions:**

The script automatically includes all required X.509v3 extensions for OCSP responder certificates:
- `basicConstraints = CA:FALSE` - Indicates this is not a CA certificate
- `keyUsage = critical,digitalSignature` - Allows the certificate to sign OCSP responses
- `extendedKeyUsage = critical,OCSPSigning` - **REQUIRED** - Marks the certificate for OCSP signing use
- `subjectKeyIdentifier = hash` - Subject key identifier
- `authorityKeyIdentifier = keyid:always,issuer:always` - Authority key identifier

**Note:** This script is for testing purposes only. For production deployments, use properly issued certificates from your PKI infrastructure with **at least 384-bit ECDSA keys** and ensure all required X.509v3 extensions are present.

### Python Test Client

A Python test client is provided:

```bash
python3 share/doc/ocsp-mpi-lite/test_ocsp_client.py
```

The test client will:
1. Test a single OCSP request
2. Test concurrent requests
3. Test revoked certificate handling

### OpenSSL Correctness Test

A comprehensive correctness test using OpenSSL:

```bash
python3 share/doc/ocsp-mpi-lite/test_ocsp_correctness_openssl.py --cert-dir ocsp_certs_256
```

This test verifies:
- Certificate status (good/revoked) is correctly reported
- Certificate chain is included in the response
- Nonce is enforced (request nonce matches response nonce)
- Response signature is valid

**Test Options:**
- `--host HOST` - OCSP server host (default: localhost)
- `--port PORT` - OCSP server port (default: 8080)
- `--cert-dir DIR` - Certificate directory (default: ocsp_certs_256)
- `--no-nonce` - Disable nonce in requests (for testing)

### X-Real-IP Header Test

Test X-Real-IP header parsing (for reverse proxy scenarios):

```bash
python3 share/doc/ocsp-mpi-lite/test_x_real_ip.py [host] [port] [real_ip]
```

**Arguments:**
- `host`: OCSP server host (default: localhost)
- `port`: OCSP server port (default: 8080)
- `real_ip`: IP address to use in X-Real-IP header (default: 192.168.1.100)

This test verifies that the server correctly extracts and logs the X-Real-IP header from HTTP requests, which is essential when the server is behind a reverse proxy.

### Hot Reload Test

Test hot reloading of CRL and certificates:

```bash
python3 share/doc/ocsp-mpi-lite/test_hot_reload_crl_and_certs.py --host localhost --port 8080 --cert-dir ocsp_certs_256
```

**Test Options:**
- `--host HOST` - OCSP server host (default: localhost)
- `--port PORT` - OCSP server port (default: 8080)
- `--cert-dir DIR` - Certificate directory (default: ocsp_certs_256)

This test verifies:
- CRL hot reload via SIGHUP signal
- Certificate/key hot reload via SIGUSR1 signal
- Server continues processing requests during reload

### Performance Test Scripts

The following shell scripts are available for performance testing and benchmarking:

#### MPI Scaling Tests

**`test_mpi_scaling.sh`**
- **Purpose**: Tests MPI scaling performance with different MPI rank counts
- **What it tests**: Compares throughput with 1, 4, and 8 MPI ranks, each with 1 worker thread
- **Usage**: `./share/doc/ocsp-mpi-lite/test_mpi_scaling.sh`
- **Key insight**: Verifies that each MPI rank has its own RNG, eliminating RNG locking between ranks

**`test_mpi_scaling_2_4_6.sh`**
- **Purpose**: Tests MPI scaling with 2, 4, and 6 MPI ranks
- **What it tests**: Measures throughput and latency across different MPI configurations
- **Usage**: `./share/doc/ocsp-mpi-lite/test_mpi_scaling_2_4_6.sh`
- **Output**: Performance metrics for each configuration

**`test_mpi_1thread.sh`**
- **Purpose**: Tests single-threaded MPI performance
- **What it tests**: Verifies optimal configuration with 1 worker thread per MPI rank
- **Usage**: `./share/doc/ocsp-mpi-lite/test_mpi_1thread.sh`
- **Note**: This is the recommended configuration to avoid RNG locking overhead

#### Compiler and Library Performance Tests

**`test_cpp17_vs_cpp20_performance.sh`**
- **Purpose**: Compares performance between C++17 and C++20 builds
- **What it tests**: Measures throughput differences between C++17 and C++20 compiled binaries
- **Usage**: `./share/doc/ocsp-mpi-lite/test_cpp17_vs_cpp20_performance.sh`
- **Note**: Requires building the server with both C++17 and C++20 standards

**`test_libcxx_performance.sh`**
- **Purpose**: Tests performance with libc++ (LLVM's C++ standard library)
- **What it tests**: Compares libc++ vs libstdc++ performance
- **Usage**: `./share/doc/ocsp-mpi-lite/test_libcxx_performance.sh`
- **Note**: Requires clang++ with libc++ support

#### Key Size and Configuration Tests

**`test_256bit_keys.sh`**
- **Purpose**: Tests performance with 256-bit ECDSA keys
- **What it tests**: Isolates the impact of key size on signing performance
- **Usage**: `./share/doc/ocsp-mpi-lite/test_256bit_keys.sh`
- **Note**: Uses `ocsp_certs_256` certificate directory

**`test_ocsp_simple.sh`**
- **Purpose**: Simple OCSP client test for basic functionality verification
- **What it tests**: Tests both valid and revoked certificates with basic OCSP requests
- **Usage**: `./share/doc/ocsp-mpi-lite/test_ocsp_simple.sh [cert_dir] [host] [port]`
- **Arguments**:
  - `cert_dir`: Certificate directory (default: `ocsp_certs`)
  - `host`: OCSP server host (default: `localhost`)
  - `port`: OCSP server port (default: `8080`)

**`test_performance_restore.sh`**
- **Purpose**: Tests performance restoration after configuration changes
- **What it tests**: Verifies that performance returns to baseline after temporary changes
- **Usage**: `./share/doc/ocsp-mpi-lite/test_performance_restore.sh`
- **Note**: Useful for regression testing after optimizations

### Multi-Issuer Testing

The server includes comprehensive multi-issuer test suites:

**Simple Multi-Issuer Test:**
```bash
# Setup test environment
./scripts/setup_multi_issuer_test.sh ocsp_certs_384 test_issuers

# Run test
python3 tests/test_multi_issuer.py --cert-dir ocsp_certs_384 --issuers-dir test_issuers
```

**Complex Multi-Issuer Test:**
```bash
# Setup complex test environment (2 Root CAs, multiple sub-CAs)
./scripts/setup_complex_multi_issuer_test.sh complex_test_certs complex_test_issuers

# Run comprehensive test using OpenSSL OCSP client
./tests/run_complex_test.sh complex_test_certs complex_test_issuers localhost 8080
```

The complex test verifies:
- Multiple Root CAs and certificate chains
- Correct issuer matching for all certificate types
- Revocation status detection (REVOKED vs GOOD)
- Proper response signing with issuer-specific responder certificates
- OpenSSL OCSP client verification

All tests pass successfully (9/9 in complex scenario).

### Using OpenSSL Directly

You can also test with OpenSSL directly:

```bash
# Create OCSP request
openssl ocsp -issuer ocsp_certs/sub_ca_cert.pem \
    -cert ocsp_certs/user1_cert.pem \
    -reqout ocsp_req.der

# Send request to server (using curl or similar)
curl -X POST --data-binary @ocsp_req.der \
    -H "Content-Type: application/ocsp-request" \
    http://localhost:8080/ > ocsp_resp.der

# Verify response
openssl ocsp -respin ocsp_resp.der \
    -issuer ocsp_certs/sub_ca_cert.pem \
    -CAfile ocsp_certs/root_ca_cert.pem \
    -verify_other ocsp_certs/ocsp_responder_cert.pem
```

---

## Performance

### Performance Considerations

The OCSP server is optimized for high throughput using:
- **MPI multiprocessing**: Multiple processes for parallel request handling
- **SO_REUSEPORT**: Kernel-level load balancing across processes
- **Optimized CRL lookups**: Hash map for O(1) serial number lookups
- **LTO (Link Time Optimization)**: Full LTO enabled for maximum performance
- **libc++**: LLVM's optimized C++ standard library

### RNG Locking Limitation

Similar to other OpenSSL-based servers, this OCSP server experiences RNG (Random Number Generator) locking limitations. The OpenSSL primary DRBG has a read-write lock that can serialize random number generation.

**Known Limitation**: OpenSSL's primary DRBG allows limited concurrent access (typically 2 readers), which limits scaling to ~2 threads per MPI rank when signing OCSP responses. We used only one thread per rank to avoid jamming the RNG.

**Important**: Each MPI rank has its own RNG state, so the RNG bottleneck does NOT affect MPI scaling. So the RNG limitation here becomes per-rank based, not global.

```bash
# Optimal: 1 thread per MPI rank
mpirun -np 4 ./ocsp_server 8080 ocsp_certs_256 1
# This gives: 4 ranks × 1 thread = 4 cores fully utilized
```

### Performance Test Results

Based on comprehensive testing with 384-bit ECDSA certificates and different MPI configurations (using std::thread, 1 worker thread per MPI rank):

| Configuration | Throughput (384-bit) | MPI Binding | Notes |
|--------------|---------------------|---------|-------|
| 2 MPI ranks | 2,293 req/s | --oversubscribe | Good performance |
| 4 MPI ranks | 2,317 req/s | --oversubscribe | Better performance |
| 6 MPI ranks | 2,328 req/s | --oversubscribe | Best performance |

**Test System Configuration:**
- **Processor**: AMD Ryzen 5 PRO 2400G (4 cores, SMT with 8 threads)
- **Operating System**: Rocky Linux 10.1 (Red Quartz), Kernel 6.12.0-124.8.1.el10_1.x86_64
- **Test Duration**: 30 seconds per configuration
- **Client Threads**: 50 concurrent threads
- **Server Certificate**: 384-bit ECDSA (P-384 curve)

**Note**: These tests were deliberately performed on a modest hardware configuration (4-core processor) to demonstrate that excellent performance can be achieved even on less powerful systems. The server's MPI-based architecture and efficient event-driven I/O enable high throughput (over 2,300 req/s with 384-bit ECDSA) regardless of hardware limitations, proving the scalability and efficiency of the implementation.

**Performance on Other CPUs**: The throughput saturation observed in these results (where 4 and 6 MPI ranks show similar performance) may exhibit different scaling characteristics on other CPU architectures. On newer AMD EPYC and Intel Xeon server processors with higher core counts, improved memory bandwidth, and advanced cache hierarchies, we expect:
- **Higher absolute throughput**: Significantly better performance than the 2,300+ req/s achieved on this 4-core system
- **Stronger scaling**: Better linear scaling with increasing MPI rank counts, potentially showing continued improvement beyond 6 ranks
- **Reduced saturation**: The performance plateau observed at 4-6 ranks may shift to higher rank counts on systems with more cores and better memory bandwidth

The MPI-based architecture is designed to scale efficiently across available CPU cores, making it well-suited for deployment on modern server hardware.

**Performance Characteristics:**
- **MPI Scaling**: Each MPI rank has independent RNG and signing processor, enabling linear scaling
- **Recommended Configuration**: 6 MPI rank with `--oversubscribe` (each with 1 worker thread using std::thread) provides optimal performance
- **Threading Model**: std::thread (1 worker thread per MPI rank) - avoids RNG locking overhead
- **SO_REUSEPORT**: Kernel-level distribution provides efficient load balancing across MPI ranks
- **epoll Implementation**: Event-driven acceptor (NGINX-style) improves connection handling
- **Binding Effect**: `--oversubscribe` allows more MPI ranks than CPU cores and provides best performance for 6 MPI ranks on the tested CPU (see above)

**Note**: Performance characteristics vary based on system configuration, key size (256-bit vs 384-bit), and workload. For your specific deployment, run the performance test scripts to determine optimal configuration.

### libc++ vs libstdc++ Peak Performance

**Test Configuration:**
- Server: OCSP server with 2 MPI ranks
- Test Duration: 30 seconds
- Client Threads: 50
- Certificates: **256-bit ECDSA keys (testing only - for performance comparison)**
- Build: Release mode with LTO enabled

**Note on Test Configuration**: 256-bit ECDSA keys were used **exclusively for performance testing purposes** to achieve higher throughput rates and obtain a larger number of samples for statistical comparison. The higher signing speed of 256-bit ECDSA (compared to 384-bit) allows for more requests per second, providing better statistical confidence when comparing the two C++ standard libraries. **This does NOT imply that 256-bit keys are acceptable for production use** - production deployments must use at least 384-bit ECDSA keys as specified in the security requirements.

**Results:**

| C++ Standard Library | Requests/sec | Total Requests | Notes |
|---------------------|--------------|----------------|-------|
| **libc++ (LLVM)** | 4,629.76 +/- 182.31| 139,165 | LLVM's C++ standard library |
| **libstdc++ (GCC)** | 4,703.04 +/- 164.27 | 141,340 | GCC's C++ standard library |

**Statistical Analysis:**

**F-Test (Variance Equality):**
- libc++ variance: 33,236.94 (std: 182.31)
- libstdc++ variance: 26,984.63 (std: 164.27)
- F-statistic: 1.2317 (libc++ variance / libstdc++ variance)
- F-critical (α=0.05, df1=9, df2=9, two-tailed): ~3.18
- **Conclusion**: F-statistic (1.2317) < F-critical (3.18) → **Variances are statistically equal** (p > 0.05)

**t-Test (Mean Equality):**
Since variances are equal, pooled t-test is appropriate:
- Mean difference: -73.28 req/s (1.56%, libstdc++ slightly higher)
- Pooled standard deviation: 173.52
- Standard error of difference: 77.60
- t-statistic: -0.9443
- t-critical (α=0.05, df=18, two-tailed): ~2.101
- **Conclusion**: |t-statistic| (0.9443) < t-critical (2.101) → **Means are statistically indistinguishable** (p > 0.05)

**Analysis:**

The statistical tests confirm that the performance difference (1.56%) is **statistically insignificant** and well within measurement variance. This indicates:

1. **Both libraries are highly optimized** for modern C++ workloads
2. **Performance is equivalent** - the difference is within statistical error
3. **Measurement variance** (system load, timing, etc.) accounts for the difference
4. **Other factors** (compiler optimizations, LTO, system load) have more impact than the standard library choice

**Conclusion:**

**Performance is statistically equivalent** - both libc++ and libstdc++ provide identical performance for this OCSP server workload. The choice between libc++ and libstdc++ should be based on factors other than performance:

- **Compatibility**: libc++ provides better cross-platform consistency
- **Standards compliance**: libc++ has excellent C++20 support
- **Development experience**: libc++ may provide better error messages
- **Ecosystem**: libstdc++ is more widely available on Linux systems

### Connection Distribution

With `SO_REUSEPORT`, the kernel distributes incoming connections across all MPI ranks. The epoll-based acceptor efficiently handles multiple connections per event, similar to NGINX's worker processes.

### Threading Architecture

- **MPI**: Used for multiprocessing across multiple processes
- **std::thread**: Used for multithreading within each process
- **Acceptor Thread**: Single thread per process for accepting connections (uses epoll for efficiency)
- **Worker Threads**: Multiple threads per process for processing OCSP requests

Each MPI rank has:
- 1 main thread (coordination)
- 1 acceptor thread (I/O bound, event-driven with epoll)
- N worker threads (CPU-intensive, where N = num_threads)
- 1-2 MPI helper threads

---

## Architecture

### Design Overview

The server uses a producer-consumer pattern with event-driven I/O:

1. **Acceptor Thread**: 
   - Uses `epoll()` for efficient event-driven connection handling (NGINX-style)
   - Accepts multiple connections per event for high throughput
   - Queues connections immediately for parallel processing
   - Non-blocking I/O for optimal responsiveness
2. **Worker Threads**: 
   - Read HTTP requests from queued connections in parallel
   - Process OCSP requests from the queue in parallel
   - Each worker can handle different connections simultaneously
3. **Request Processing**: 
   - Parse OCSP request
   - Check certificate status against CRL (O(1) hash map lookup)
   - Copy nonce from request to response (nonce enforcement)
   - Create and sign OCSP response
   - Include certificate chain in response
   - Send response to client

### OCSP Response Details

The server creates RFC 6960 compliant OCSP responses:

- **Status**: Certificate status (good, revoked, unknown)
- **This Update**: Current time
- **Next Update**: Time when next update is expected (1 hour from now)
- **Revocation Time**: Time when certificate was revoked (if revoked)
- **Revocation Reason**: Reason for revocation (if available in CRL)
- **Nonce**: Copied from request (nonce enforcement)
- **Signature**: Signed with OCSP responder certificate
- **Certificate Chain**: Includes full certificate chain

---

## CRL Support

### CRL Overview

The server reads CRL files to determine certificate revocation status:

- CRL is loaded at startup from `cert_dir/crl.pem` (or specified via `--crl`)
- In multi-issuer mode, each issuer has its own CRL loaded from `issuers_dir/issuer_name/crl.pem`
- **Optimized Lookups**: Uses hash map for O(1) CRL lookups instead of O(n) linear search
- Certificates are checked against the appropriate issuer's CRL by serial number
- The server matches requests to issuers by comparing issuer name hash from OCSP_CERTID with CRL issuer name hash
- Revocation reasons are extracted from CRL extensions if available
- If CRL is not available, certificates are marked as "unknown" status

### Hot CRL Reload

The OCSP server supports **hot reloading** of Certificate Revocation Lists (CRL) without interrupting service. This allows you to update the revocation list while the server is running, ensuring continuous availability.

**Note:** Only CRL files support hot reload. Private keys, responder certificates, and certificate chains are loaded once at server startup and **cannot be reloaded without restarting the server**. To update keys or certificates, you must stop the service, replace the files, and restart the server.

**How It Works:**
- **Signal-based reload**: SIGHUP signal triggers CRL reload
- **Multi-issuer support**: In multi-issuer mode, SIGHUP reloads all CRLs for all issuers
- **Thread-safe**: Uses `std::shared_mutex` for concurrent access
- **Zero-downtime**: Worker threads continue processing requests during reload
- **Hash map rebuild**: Automatically rebuilds the optimized hash map after loading new CRL
- **Per-MPI-rank**: Each MPI rank reloads its own CRL(s) independently

**Architecture:**

1. **Read access**: Worker threads use `std::shared_lock` for concurrent CRL lookups
2. **Write access**: Reload uses `std::unique_lock` to atomically swap CRL and hash map
3. **Atomic flag**: `crl_reload_requested` flag ensures only one thread per MPI rank performs reload

**Reload Process:**

1. SIGHUP signal sets `crl_reload_requested` flag
2. Worker thread detects flag and calls `reload_crl()`
3. New CRL is loaded from file
4. New hash map is built
5. Exclusive lock acquired, old CRL freed, new CRL and hash map swapped
6. Service continues with updated CRL

### CRL Reload Usage

**Reload CRL via Systemd:**

```bash
# Send SIGHUP to reload CRL (recommended method)
systemctl --user kill -s HUP ocsp-mpi-lite

# Or send directly to main process
kill -HUP $(systemctl --user show -p MainPID --value ocsp-server)
```

**Reload CRL via Process ID:**

```bash
# Find the main MPI rank
ps aux | grep ocsp_server | grep -v grep

# Send SIGHUP to all MPI ranks (each rank reloads independently)
pkill -HUP -f ocsp_server
```

**CRL Validation Before Deployment:**

Before deploying a new CRL file, it is **critical** to validate it to prevent server crashes from invalid or malicious CRL files. A validation script is provided for this purpose:

```bash
./bin/validate_crl.py --crl <new_crl.pem> --ca <ca_cert.pem> [--max-age-days <days>]
```

**What the script validates:**

1. **CRL Structure**: Verifies the CRL file has valid PEM format and can be parsed as an X.509 CRL
2. **CRL Signature**: Verifies the CRL signature using the CA certificate (ensures CRL is authentic)
3. **CRL Issuer Match**: Verifies the CRL issuer matches the expected CA certificate subject (prevents wrong CRL deployment)
4. **CRL Freshness**: Checks that the CRL is not expired and not too old (configurable max age, default: 7 days)

**Usage Examples:**

```bash
# Validate new CRL before deployment
./bin/validate_crl.py --crl /path/to/new_crl.pem --ca /path/to/sub_ca_cert.pem

# Validate with custom max age (3 days)
./bin/validate_crl.py --crl new_crl.pem --ca sub_ca_cert.pem --max-age-days 3

# Validate using certificate directory
./bin/validate_crl.py --crl new_crl.pem --ca sub_ca_cert.pem --cert-dir ocsp_certs_384
```

**Why this is important:**

- **Prevents server crashes**: Invalid CRL files can cause the server to fail during hot reload
- **Security**: Ensures CRL comes from the expected CA (prevents malicious CRL injection)
- **Data integrity**: Verifies CRL structure is correct before deployment
- **Freshness**: Ensures CRL is current and not expired

**Certificate and Key Validation Before Deployment:**

Before deploying new private keys, responder certificates, or certificate chains, it is **critical** to validate them to prevent server crashes. A validation script is provided for this purpose:

```bash
./bin/validate_certificates.py --key <key_file> --cert <cert_file> [--chain <chain_file>]
```

**What the script validates:**

1. **Private Key Structure**: Verifies the private key file has valid PEM format and can be parsed
2. **Certificate Structure**: Verifies the certificate file has valid PEM format and can be parsed as X.509
3. **Key-Certificate Match**: **MOST CRITICAL CHECK** - Verifies that the certificate's public key matches the public key derived from the private key. This is the **most important validation** because:
   - If the private key does not belong to the certificate, the server **will crash** when trying to sign OCSP responses
   - The server uses the private key to sign responses, and the certificate's public key must match
   - This check prevents deployment of mismatched key/certificate pairs that would cause immediate server failure
4. **Certificate Validity**: Checks that the certificate is not expired and not yet valid (with warning if expiring soon)
5. **Certificate Extensions**: **CRITICAL** - Verifies all required X.509v3 extensions are present:
   - **extendedKeyUsage with OCSPSigning** (REQUIRED - certificate cannot be used for OCSP without this)
   - **keyUsage with digitalSignature** (REQUIRED - certificate must be able to sign OCSP responses)
   - **basicConstraints = CA:FALSE** (should be present - OCSP responder should not be a CA)
   - Validation fails if critical extensions are missing
6. **Certificate Chain**: If provided, verifies:
   - Chain structure is valid
   - Chain certificates link properly (responder -> sub-CA -> root CA)
   - All chain certificates are valid and not expired
   - Responder certificate signature is verified against the chain

**Usage Examples:**

```bash
# Validate certificates with chain
./bin/validate_certificates.py --key ocsp_responder_key.pem --cert ocsp_responder_cert.pem --chain ocsp_chain.pem

# Validate without chain
./bin/validate_certificates.py --key ocsp_responder_key.pem --cert ocsp_responder_cert.pem

# Validate using certificate directory
./bin/validate_certificates.py --key ocsp_responder_key.pem --cert ocsp_responder_cert.pem --chain ocsp_chain.pem --cert-dir ocsp_certs_384
```

**Why this is important:**

- **Prevents server crashes**: Invalid or mismatched keys/certificates will cause the server to fail during startup or when signing responses
- **Security**: Ensures certificates are valid and properly linked in the chain
- **Key-Certificate matching**: **Most critical check** - Verifies the private key belongs to the certificate. Without this check, the server will crash when attempting to sign OCSP responses
- **Data integrity**: Verifies certificate structure and validity before deployment

**Deployment Workflow for Keys/Certificates:**

1. **Validate new files**: Run `validate_certificates.py` on the new key, certificate, and chain files
2. **If validation passes**: Replace the old files with the new ones
3. **Restart server**: Keys and certificates require a full server restart (they cannot be hot-reloaded like CRL)
4. **Verify startup**: Check server logs to confirm successful startup

**Deployment Workflow for CRL:**

1. **Validate new CRL**: Run `validate_crl.py` on the new CRL file
2. **If validation passes**: Replace the old CRL with the new one
3. **Reload CRL**: Send SIGHUP to trigger hot reload (see CRL Reload Usage above)
4. **Verify reload**: Check server logs to confirm successful reload

**Verify Reload:**

Check server logs to confirm reload:

```bash
# View recent logs
journalctl --user -u ocsp-mpi-lite -n 50 --no-pager | grep -E "CRL|reload"

# Expected output:
# CRL reloaded: X revoked certificates (hash map rebuilt)
```

**Example Workflow:**

```bash
# 1. Update CRL file
cp new_crl.pem /path/to/ocsp_certs_384/crl.pem

# 2. Reload without stopping service
systemctl --user kill -s HUP ocsp-mpi-lite

# 3. Verify reload
journalctl --user -u ocsp-mpi-lite -n 20 | grep "CRL reloaded"

# 4. Test with OCSP request
python3 share/doc/ocsp-mpi-lite/test_ocsp_correctness_openssl.py --cert-dir ocsp_certs_384
```

### CRL Reload Implementation

**Code Structure:**
- **Signal handler**: `crl_reload_signal_handler()` sets reload flag
- **Reload function**: `reload_crl()` performs thread-safe CRL swap
- **Worker thread**: Checks reload flag in main loop
- **CRL access**: Uses `std::shared_mutex` for thread-safe reads/writes

**Thread Safety:**

```cpp
// Read access (concurrent lookups allowed)
std::shared_lock<std::shared_mutex> lock(ocsp_certs->crl_mutex);
auto it = ocsp_certs->crl_revoked_map.find(serial_hex);

// Write access (exclusive during reload)
std::unique_lock<std::shared_mutex> lock(ocsp_certs->crl_mutex);
ocsp_certs->crl = new_crl;
ocsp_certs->crl_revoked_map = std::move(new_crl_revoked_map);
```

**Performance Impact:**
- **Reload time**: < 100ms for typical CRL (1000 revoked certificates)
- **Request processing**: Continues during reload (zero downtime)
- **Memory**: Temporary increase during hash map rebuild, then returns to normal

**MPI Considerations:**

With multiple MPI ranks:
- Each rank reloads independently
- SIGHUP should be sent to all MPI ranks
- Use `systemctl --user kill -s HUP` to signal all processes
- Or use `pkill -HUP -f ocsp_server` to signal all ranks

### CRL Reload Troubleshooting

**Reload not happening:**
- Check if SIGHUP is being sent to correct process
- Verify worker threads are running (check logs)
- Check for errors in server logs

**Reload fails:**
- Verify CRL file path is correct
- Check file permissions (server must read file)
- Verify CRL file format is valid (PEM or DER)
- Check disk space

**Performance issues after reload:**
- Monitor CPU usage (hash map rebuild is CPU-intensive)
- Check memory usage (should return to normal after rebuild)
- Verify new CRL size (very large CRLs may take longer)

**Best Practices:**
1. **Update CRL file first**: Ensure new CRL file is written before sending SIGHUP
2. **Verify file permissions**: Server must have read access to CRL file
3. **Check logs**: Always verify reload succeeded in logs
4. **Test reload**: Test reload procedure in staging before production
5. **Monitor performance**: Reload is fast but monitor for any issues

**Security Considerations:**
- **File permissions**: CRL file should be readable by server process only
- **File integrity**: Verify CRL file before updating (checksums, signatures)
- **Atomic updates**: Consider using atomic file operations (write to temp, then rename)
- **Backup**: Keep backup of previous CRL in case of issues

---

## X-Real-IP Support

### Overview

The OCSP server supports reading the `X-Real-IP` HTTP header, which is commonly set by reverse proxy servers (e.g., nginx, Apache) to preserve the original client IP address when forwarding requests. The X-Real-IP value is automatically extracted and logged in structured log fields when logging is enabled.

### Implementation Details

**Code Changes:**

1. **ClientRequest Structure**: Added `std::string real_ip` field to store the X-Real-IP header value.

2. **HTTP Header Parsing**: Modified `read_http_request()` function to:
   - Parse the `X-Real-IP` header (case-insensitive: `X-Real-IP:` or `x-real-ip:`)
   - Extract the IP address value
   - Store it in the `ClientRequest` structure

3. **Client IP Resolution**: Added `get_client_ip()` helper function that:
   - **Prefers** `X-Real-IP` header if present (set by reverse proxy)
   - **Falls back** to socket address if header is not present
   - Returns "unknown" if neither is available

4. **Logging**: Updated debug logging to include:
   - Client IP address (from X-Real-IP or socket)
   - Indicator when X-Real-IP is used: `(X-Real-IP)`

### Security Considerations

**IMPORTANT**: The `X-Real-IP` header should only be trusted if the request comes from a **trusted reverse proxy**. In production environments:

1. **Validate Proxy Source**: Ensure that requests with `X-Real-IP` only come from trusted proxy IPs
2. **Network Isolation**: Use firewall rules to prevent direct access to the OCSP server, forcing all traffic through the proxy
3. **Header Validation**: Consider validating the IP format in the header value
4. **Rate Limiting**: Use the real IP for rate limiting and security policies

### Usage Examples

**With Reverse Proxy (nginx):**

```nginx
location /ocsp {
    proxy_pass http://ocsp-backend:8080;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

**Direct Access:**

When accessing the server directly (without proxy), the server will automatically use the socket IP address.

### Testing

A test script is provided to verify X-Real-IP parsing:

```bash
python3 share/doc/ocsp-mpi-lite/test_x_real_ip.py [host] [port]
```

The test script includes:
- **IPv4 addresses**: Standard IPv4 addresses (e.g., `10.0.0.50`, `172.16.0.100`)
- **IPv6 addresses**: 
  - Full format: `2001:0db8:85a3:0000:0000:8a2e:0370:7334`
  - Compressed format: `2001:db8:85a3::8a2e:370:7334`
  - Localhost: `::1`
  - Link-local: `fe80::1`
- **No header**: Requests without `X-Real-IP` header (falls back to socket IP)
- Verifies that the server handles all cases correctly

---

## Logging

### Logging Overview

The OCSP server uses **high-performance structured logging** via systemd journal (`sd_journal_sendv()`) for production deployments, with automatic fallback to `std::cout` if systemd is not available. Logging is designed to minimize I/O overhead while providing detailed request-level information for monitoring, debugging, and audit purposes.

**Key Features:**
- **Structured logging**: All log entries include structured fields for easy querying and filtering
- **High performance**: Uses systemd journal for efficient logging with minimal overhead
- **Runtime control**: Logging can be enabled/disabled at runtime via SIGUSR2 signal (no restart required)
- **Request-level detail**: Logs each OCSP request with timing, client IP, and processing metrics
- **X-Real-IP support**: Automatically extracts and logs X-Real-IP header from reverse proxies

**Default Behavior:**
- **Request logging is DISABLED by default** to maximize performance under high load
- Logging can be enabled at startup with `--enable-logging` option
- Logging can be toggled at runtime via SIGUSR2 signal without restarting the server

### Enabling and Disabling Logging

**Enable at Startup:**

Add `--enable-logging` to the server startup options:

```bash
# In systemd service configuration file (/etc/sysconfig/ocsp-mpi-lite or ~/.config/ocsp-mpi-lite/config)
OPTIONS="--mpi 6 --port 8080 --cert-dir ocsp_certs_384 --enable-logging"
```

**Toggle at Runtime (No Restart Required):**

Use SIGUSR2 signal to toggle logging on/off:

```bash
# For system-wide service
sudo systemctl kill -s USR2 ocsp-mpi-lite

# For user service
systemctl --user kill -s USR2 ocsp-mpi-lite

# Or send directly to process
kill -USR2 $(systemctl --user show -p MainPID --value ocsp-mpi-lite)
```

**Verify Logging Status:**

Check server logs to see current logging state:
```bash
journalctl --user -u ocsp-mpi-lite -n 5 | grep -i "logging\|LOGGING"
```

Expected output when toggled:
```
[LOGGING] Request logging ENABLED (toggled via SIGUSR2)
[LOGGING] Request logging DISABLED (toggled via SIGUSR2)
```

### Log Format and Structured Fields

When request logging is enabled, the server logs structured information about each request to the systemd journal.

**Viewing Logs:**

For **system-wide services**:
```bash
# Follow logs in real-time
sudo journalctl -u ocsp-mpi-lite -f

# View recent logs
sudo journalctl -u ocsp-mpi-lite -n 50

# View logs since a specific time
sudo journalctl -u ocsp-mpi-lite --since "10 minutes ago"
```

For **user services**:
```bash
# Follow logs in real-time
journalctl --user-unit ocsp-mpi-lite -f

# View recent logs
journalctl --user-unit ocsp-mpi-lite -n 50

# View logs since a specific time
journalctl --user-unit ocsp-mpi-lite --since "10 minutes ago"

# View structured logs in JSON format
journalctl --user-unit ocsp-mpi-lite -o json-pretty

# Filter logs by field (e.g., specific request ID or client IP)
journalctl --user-unit ocsp-mpi-lite -o json-pretty | grep "OCSP_REQ_ID"
```

**Log Format:**

Each request generates two log entries:

1. **START entry** - When request processing begins:
```
[START REQ#123] Time=18:30:15.123 Size=105 bytes CLIENT_IP=127.0.0.1 PID=12345 REQ_ID=123 TID=67890 WORKER_IDX=0
```

2. **DONE entry** - When request processing completes:
```
[DONE REQ#123] Processing=1834μs Total=1925μs Response=2455 bytes CLIENT_IP=127.0.0.1 PID=12345 REQ_ID=123 TID=67890 WORKER_IDX=0
```

**Structured Fields:**

The logs include structured fields that can be queried:
- `OCSP_REQ_ID`: Unique request identifier
- `OCSP_CLIENT_IP`: Client IP address (from X-Real-IP header if present, otherwise from socket)
- `OCSP_X_REAL_IP`: X-Real-IP header value (only present when header is sent by proxy)
- `OCSP_PID`: Process ID
- `OCSP_TID`: Thread ID
- `OCSP_WORKER_IDX`: Worker thread index

**X-Real-IP Header:**

The server automatically extracts and logs the `X-Real-IP` HTTP header when present. This header is typically set by reverse proxy servers (e.g., nginx, Apache) to convey the original client's IP address.

- **When X-Real-IP is present**: The `OCSP_X_REAL_IP` field is logged with the header value, and `OCSP_CLIENT_IP` uses this value
- **When X-Real-IP is not present**: Only `OCSP_CLIENT_IP` is logged (from the socket connection), and `OCSP_X_REAL-IP` field is not included

**Example with X-Real-IP:**
```
[START REQ#456] Time=18:30:15.123 Size=105 bytes CLIENT_IP=10.0.0.50 PID=12345 REQ_ID=456 TID=67890 WORKER_IDX=0
```
With structured fields: `OCSP_CLIENT_IP=10.0.0.50`, `OCSP_X_REAL_IP=10.0.0.50`

**Example without X-Real-IP (direct connection):**
```
[START REQ#457] Time=18:30:15.456 Size=105 bytes CLIENT_IP=127.0.0.1 PID=12345 REQ_ID=457 TID=67891 WORKER_IDX=1
```
With structured fields: `OCSP_CLIENT_IP=127.0.0.1` (no `OCSP_X_REAL_IP` field)

**Note:** The server supports both IPv4 and IPv6 addresses in the X-Real-IP header.

**API:**

- **Function: `get_client_ip(const ClientRequest& request)`**
  - Returns the client IP address, preferring X-Real-IP header over socket address.
  - **Returns**: `std::string` - IP address or "unknown"

- **Function: `read_http_request(int client_fd, std::string& real_ip)`**
  - Reads HTTP request and extracts X-Real-IP header.
  - **Parameters**:
    - `client_fd`: Client socket file descriptor
    - `real_ip`: Output parameter to store X-Real-IP header value
  - **Returns**: `std::vector<unsigned char>` - Request body data (OCSP request)

---

## Troubleshooting

### Server Won't Start

- Check that certificates are in the correct directory
- Verify certificate files are readable
- Check that port is not already in use
- Ensure MPI is properly initialized
- Verify libc++ is installed if using clang++

### OCSP Responses Fail Verification

- Verify certificate chain is correct
- Check that OCSP responder certificate has OCSPSigning extended key usage
- Ensure CRL is up to date
- Verify that responder certificate is signed by a CA in the chain
- Check that nonce is present in request and matches response
- Verify certificate chain is included in response

### Performance Issues

- Check RNG locking limitations (use 1 thread per MPI rank)
- Monitor CPU usage per thread
- Check network I/O bottlenecks
- Verify CRL file size (large CRLs may impact performance)
- Ensure LTO is enabled for optimal performance
- Check that libc++ is being used (if available)

---

## License

See LICENSE file for details.

---

## Acknowledgments

This project was developed with support and resources from the following institutions:

1. **University of Southern California, Los Angeles**  
   Warshel Center for Multiscale Simulations  
   The initial concept was conceived and the first prototype code was developed here.

2. **Sofia University "St. Kliment Ohridski"**  
   University Centre for Communication and Information Technologies  
   The first production-oriented PKI implementation was developed during the beta phase.

3. **Discoverer Petascale Supercomputer at SofiaTech Park**  
   The codebase was finalized and modernized into a C++20 compliant production-ready project.

---

## Third-Party Software

This project uses the following third-party software:

### Open MPI

**Copyright:** Copyright (c) 2004-2024 The Open MPI Community  
**License:** BSD 3-Clause License  
**Website:** https://www.open-mpi.org/  
**Used for:** MPI-based parallelization and inter-process communication

### LLVM/Clang

**Copyright:** Copyright (c) 2003-2024 LLVM Project  
**License:** Apache License 2.0 with LLVM Exceptions  
**Website:** https://llvm.org/  
**Components used:**
- clang++ (C++ compiler)
- libc++ (C++ standard library)
- lld (linker)

### OpenSSL

**Copyright:** Copyright (c) 1998-2024 The OpenSSL Project Authors  
**License:** Apache License 2.0  
**Website:** https://www.openssl.org/  
**Used for:** OCSP protocol implementation, cryptographic operations, certificate handling

---

## Future Plans

Future releases of ocsp-mpi-lite will explore the following enhancements:

### Hardware Acceleration for ECDSA Signing

- **GPU Acceleration**: Leverage GPU compute capabilities for parallel ECDSA signing operations
- **Hardware Security Modules (HSM)**: Integration with HSM devices for secure key storage and accelerated signing
- **CPU-Specific Optimizations**: Utilize CPU instruction set extensions (e.g., Intel QAT, AMD Secure Memory Encryption) for improved performance

### Post-Quantum Cryptography Support

- **OpenSSL 3.6+ Integration**: Implementation of post-quantum signature algorithms based on OpenSSL 3.6+ support
- **Hybrid Signatures**: Support for hybrid classical/post-quantum signature schemes for transition period
- **Algorithm Selection**: Configurable signature algorithms to support both classical ECDSA and post-quantum alternatives

### Virtual OCSP Hosting

- **Multi-CA Support**: Ability for a single OCSP server instance to serve multiple Certificate Authorities (CAs)
- **Request Routing**: Automatic routing of OCSP requests to the appropriate CA based on certificate issuer or request content
- **Per-CA Configuration**: Independent configuration of responder certificates, certificate chains, and CRLs for each hosted CA
- **Resource Management**: Efficient resource allocation and isolation between different CA contexts

### Containerization Support

- **Podman Support**: Container images and deployment procedures for Podman (rootless and rootful modes)
- **Docker Support**: Container images and deployment procedures for Docker
- **Container Orchestration**: Support for Kubernetes and other container orchestration platforms
- **Image Distribution**: Official container images published to container registries
- **Security Hardening**: Container-specific security configurations and best practices
- **Volume Management**: Proper handling of certificate storage, CRL updates, and persistent data in containerized environments

These enhancements will maintain backward compatibility while providing options for improved performance, future-proofing against quantum computing threats, enabling cost-effective multi-CA deployments, and modern containerized deployment options.

---

## Appendix A: OpenSSL Embedded Parallelism Analysis

### OpenSSL Version

**Installed Version**: OpenSSL 3.5.1  
**Build Date**: 1 Jul 2025  
**Providers Available**:
- `default` (OpenSSL Default Provider) - version 3.5.1
- `pkcs11` (PKCS#11 Provider) - version 3.2.2

### OpenSSL Async Support Status

**Async Functions Available in Library**: Yes
- `ASYNC_init_thread`
- `ASYNC_start_job`
- `ASYNC_pause_job`
- `ASYNC_get_wait_ctx`
- `ASYNC_is_capable`

**Async Support for Software ECDSA**: No
- Async jobs are designed for hardware acceleration (HSMs, QAT)
- Software ECDSA operations are synchronous
- Using async for software crypto would add overhead without benefit

### Implementation

#### Signing Method

The OCSP server uses:
```cpp
OCSP_basic_sign(basic_resp, ocsp_certs->responder_cert, 
                ocsp_certs->responder_key, EVP_sha256(),
                ocsp_certs->chain, 0)
```

**Internal behavior**:
1. `OCSP_basic_sign` creates temporary `EVP_MD_CTX` and `EVP_PKEY_CTX` contexts
2. Performs ECDSA signing operation
3. Destroys contexts after signing

#### OpenSSL Initialization

```cpp
OpenSSL_add_all_algorithms();  // Deprecated in 3.0+, but still works
ERR_load_crypto_strings();      // Deprecated in 3.0+, but still works
```

These functions are deprecated in OpenSSL 3.0+ but remain functional. OpenSSL 3.0+ uses provider architecture, and the deprecated functions continue to work for compatibility.

### OpenSSL Parallelism Options

#### 1. Context Reuse

**Context Creation Overhead**: 
- Each `OCSP_basic_sign` call creates new `EVP_MD_CTX` and `EVP_PKEY_CTX` contexts
- Context creation and destruction occurs on every request
- Memory allocation overhead is present

**Context Reuse Approach**: Reuse contexts per worker thread

**Implementation**:
- Create `EVP_MD_CTX` and `EVP_PKEY_CTX` once per worker thread
- Store in thread-local storage
- Reset contexts between operations (don't destroy)
- Use lower-level EVP APIs instead of `OCSP_basic_sign`

**Potential Benefits**:
- 10-20% performance improvement in signing operations
- Reduced memory allocations
- Better CPU cache locality
- Lower latency per request

**Code Changes Required**:
1. Replace `OCSP_basic_sign` with manual signing using `EVP_DigestSign*` APIs
2. Create thread-local contexts
3. Reuse contexts for all signing operations

#### 2. Async Jobs

**What Async Jobs Are For**:
- Hardware Security Modules (HSMs)
- Intel QuickAssist Technology (QAT)
- Other hardware crypto accelerators
- Operations that can be offloaded to external devices

**Why Not for Software ECDSA**:
- Software ECDSA is already fast and synchronous
- Async overhead (context switching, job management) would slow it down
- No hardware to offload to
- Default provider doesn't support async for software algorithms

**When to Consider**:
- If you have QAT hardware available
- If using HSM for signing
- If provider supports async operations

#### 3. Provider Architecture

**Current**: Using default provider (software ECDSA)  
**Status**: Optimal for software-based signing

**Alternative Providers**:
- **FIPS Provider**: FIPS 140-2 validated (if compliance required)
- **PKCS#11 Provider**: For HSM integration
- **Custom Providers**: Third-party implementations

**For Performance**: Default provider is already optimized for software ECDSA.

### Context Reuse Analysis

#### Implementation Status

**Not Implementable Without Major Refactoring**

`OCSP_basic_sign()` is a high-level convenience function that:
1. Creates `EVP_MD_CTX` and `EVP_PKEY_CTX` contexts internally
2. Sets the signer certificate
3. Adds certificate chain
4. Encodes response data to DER
5. Signs the data
6. Constructs and sets the SignerInfo structure
7. Destroys contexts after signing

**Limitation**: OpenSSL does not provide an API to pass pre-allocated contexts to `OCSP_basic_sign()`.

#### Implementation Challenges

To implement true context reuse, we would need to:
1. Replace `OCSP_basic_sign()` with manual signing
2. Use `OCSP_basic_set1_signer()` to set signer (if available in OpenSSL version)
3. Use `OCSP_basic_add1_cert()` to add chain certificates
4. Manually encode the `tbsResponseData` structure to DER
5. Sign it using `EVP_DigestSign*` APIs with reused contexts
6. Manually construct and set the `SignerInfo` structure in the OCSP response

**Complexity**: This requires deep knowledge of OCSP ASN.1 structure and is error-prone.

#### Current Solution

**Using `OCSP_basic_sign()`**:
- Well-tested and standard approach
- OpenSSL 3.0+ is thread-safe
- OpenSSL 3.0+ internally optimizes context management
- Performance impact of context creation is minimal
- Suitable for production use

#### Performance Impact

**Current (OCSP_basic_sign)**:
- Context creation overhead: ~1-2% of signing time
- Thread-safe and optimized by OpenSSL 3.0+
- Reliable and maintainable

**Potential (Manual Signing with Context Reuse)**:
- Theoretical improvement: 10-20% faster signing
- Risk: High (complex ASN.1 manipulation, potential bugs)
- Maintenance: High (more code to maintain)
- Recommendation: Not worth the risk for minimal gain

### Thread Safety

**OpenSSL 3.0+**: Thread-safe by default
- No need for `CRYPTO_set_locking_callback`
- Each MPI rank has independent OpenSSL state
- Worker threads can safely use OpenSSL concurrently

**Current Status**: Thread-safe (OpenSSL 3.5.1)

### Conclusion and Recommendations

#### Summary

1. **Async Jobs**: Not applicable for software ECDSA (designed for hardware acceleration)
2. **Context Reuse**: Not practical for OCSP signing due to OpenSSL API limitations
3. **Current Approach**: `OCSP_basic_sign()` is optimal for production use

#### Recommendations

1. **Keep Current Implementation**: `OCSP_basic_sign()` is well-tested and optimized
2. **OpenSSL 3.0+ Benefits**: Thread-safe with internal optimizations
3. **Hardware Acceleration**: Consider HSM/QAT if available for better performance
4. **Other Optimizations**: Focus on:
   - CRL lookup optimization (implemented with hash map)
   - HTTP parsing optimization (optimized)
   - Network I/O optimization (using SO_REUSEPORT)

#### Future Considerations

If significant performance improvement is needed:
1. **Hardware Acceleration**: Use HSM or QAT with async jobs
2. **Algorithm Change**: Consider EdDSA (faster than ECDSA) if security requirements allow
3. **Batch Processing**: Process multiple OCSP requests in a single signing operation (if supported)

#### Performance Baseline

Current implementation with OpenSSL 3.5.1:
- Thread-safe by default
- Optimized context management internally
- Minimal overhead from context creation (~1-2% of signing time)
- Production-ready and maintainable

#### Code Example (Context Reuse)

```cpp
// Thread-local contexts
thread_local EVP_MD_CTX* signing_md_ctx = nullptr;
thread_local bool contexts_initialized = false;

// Initialize once per thread
if (!contexts_initialized) {
    signing_md_ctx = EVP_MD_CTX_new();
    if (EVP_DigestSignInit(signing_md_ctx, nullptr, EVP_sha256(), 
                           nullptr, ocsp_certs->responder_key) <= 0) {
        // Error handling
    }
    contexts_initialized = true;
}

// Reuse for signing (reset between operations)
EVP_MD_CTX_reset(signing_md_ctx);
// ... perform signing operations
```

#### References

- OpenSSL 3.0 Provider Architecture: https://www.openssl.org/docs/man3.0/man7/provider.html
- OpenSSL Async Jobs: https://www.openssl.org/docs/man3.0/man3/ASYNC_start_job.html
- EVP Signing APIs: https://www.openssl.org/docs/man3.0/man3/EVP_DigestSignInit.html
- OpenSSL Thread Safety: https://www.openssl.org/docs/man3.0/man3/OPENSSL_thread_stop.html

---

## Appendix B: X-Real-IP Header Support

### Overview

The OCSP server supports reading the `X-Real-IP` HTTP header, which is commonly set by reverse proxy servers (e.g., nginx, Apache) to preserve the original client IP address when forwarding requests.

### Implementation Details

#### Code Structure

1. **ClientRequest Structure**: The `ClientRequest` structure includes a `std::string real_ip` field to store the X-Real-IP header value.

2. **HTTP Header Parsing**: The `read_http_request()` function:
   - Parses the `X-Real-IP` header (case-insensitive: `X-Real-IP:` or `x-real-ip:`)
   - Extracts the IP address value
   - Stores it in the `ClientRequest` structure

3. **Client IP Resolution**: The `get_client_ip()` helper function:
   - Prefers `X-Real-IP` header if present (set by reverse proxy)
   - Falls back to socket address if header is not present
   - Returns "unknown" if neither is available

4. **Logging**: Debug logging includes:
   - Client IP address (from X-Real-IP or socket)
   - Indicator when X-Real-IP is used: `(X-Real-IP)`

#### Security Considerations

**IMPORTANT**: The `X-Real-IP` header should only be trusted if the request comes from a trusted reverse proxy. In production environments:

1. **Validate Proxy Source**: Requests with `X-Real-IP` must only come from trusted proxy IPs
2. **Network Isolation**: Firewall rules prevent direct access to the OCSP server, forcing all traffic through the proxy
3. **Header Validation**: IP format validation in the header value is recommended
4. **Rate Limiting**: The real IP is used for rate limiting and security policies

### Usage

#### With Reverse Proxy (nginx)

```nginx
location /ocsp {
    proxy_pass http://ocsp-backend:8080;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

#### Direct Access

When accessing the server directly (without proxy), the server automatically uses the socket IP address.

### Testing

A test script verifies X-Real-IP parsing:

```bash
python3 share/doc/ocsp-mpi-lite/test_x_real_ip.py [host] [port]
```

The test script includes:
- IPv4 addresses: Standard IPv4 addresses (e.g., `10.0.0.50`, `172.16.0.100`)
- IPv6 addresses: 
  - Full format: `2001:0db8:85a3:0000:0000:8a2e:0370:7334`
  - Compressed format: `2001:db8:85a3::8a2e:370:7334`
  - Localhost: `::1`
  - Link-local: `fe80::1`
- No header: Requests without `X-Real-IP` header (falls back to socket IP)
- The server handles all cases correctly

### Debug Logging

When debug mode is enabled, the server logs include the client IP:

**IPv4 with X-Real-IP:**
```
[REQ#123 START] PID=12345 TID=67890 Worker_Index=0 Time=18:30:15.123 Client_IP=10.0.0.50 (X-Real-IP) Size=256 bytes
```

**IPv6 with X-Real-IP:**
```
[REQ#124 START] PID=12345 TID=67891 Worker_Index=1 Time=18:30:15.456 Client_IP=2001:db8:85a3::8a2e:370:7334 (X-Real-IP) Size=256 bytes
```

**Without X-Real-IP header (uses socket IP):**
```
[REQ#125 START] PID=12345 TID=67892 Worker_Index=2 Time=18:30:15.789 Client_IP=127.0.0.1 Size=256 bytes
```

The server supports both IPv4 and IPv6 addresses in the X-Real-IP header.

### API

#### Function: `get_client_ip(const ClientRequest& request)`

Returns the client IP address, preferring X-Real-IP header over socket address.

**Returns**: `std::string` - IP address or "unknown"

#### Function: `read_http_request(int client_fd, std::string& real_ip)`

Reads HTTP request and extracts X-Real-IP header.

**Parameters**:
- `client_fd`: Client socket file descriptor
- `real_ip`: Output parameter to store X-Real-IP header value

**Returns**: `std::vector<unsigned char>` - Request body data (OCSP request)

### Future Enhancements

Potential improvements:
1. **X-Forwarded-For Support**: Parse and handle `X-Forwarded-For` header (comma-separated list)
2. **IP Validation**: Validate IP address format in X-Real-IP header
3. **Trusted Proxy List**: Configuration option to specify trusted proxy IPs
4. **Security Policies**: Rate limiting and access control based on real IP

---

## References

- [RFC 6960 - X.509 Internet Public Key Infrastructure Online Certificate Status Protocol](https://tools.ietf.org/html/rfc6960)
- [OpenSSL OCSP Documentation](https://www.openssl.org/docs/manmaster/man3/OCSP_request_new.html)
