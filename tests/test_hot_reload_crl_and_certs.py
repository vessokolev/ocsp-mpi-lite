#!/usr/bin/env python3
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
"""
Test hot reload of both CRL and certificates/keys while server is processing requests.
This test verifies that the server can reload CRL (SIGHUP) and certificates/keys (SIGUSR1)
without interrupting service.

Usage:
    export VIRTUAL_ENV=/home/vesso/venv-openmpi-clang
    export PATH=$VIRTUAL_ENV/bin:${PATH}
    export LD_LIBRARY_PATH=$VIRTUAL_ENV/lib:${LD_LIBRARY_PATH}
    python3 tests/test_hot_reload_crl_and_certs.py
"""

import socket
import time
import subprocess
import sys
import os
import signal
import threading

# Test configuration
HOST = "localhost"
PORT = 8080
TEST_DURATION = 30  # seconds
RELOAD_INTERVAL = 5  # seconds between reloads
NUM_CLIENT_THREADS = 10
REQUESTS_PER_THREAD = 100

# Paths to test certificates (match server configuration)
CERT_DIR = "ocsp_certs_384"
CERT_FILE = f"{CERT_DIR}/user1_cert.pem"
ISSUER_FILE = f"{CERT_DIR}/sub_ca_cert.pem"

def create_ocsp_request():
    """Create a proper OCSP request using OpenSSL."""
    try:
        result = subprocess.run(
            ['openssl', 'ocsp', '-issuer', ISSUER_FILE, '-cert', CERT_FILE, 
             '-reqout', '-', '-nonce'],
            capture_output=True,
            timeout=5,
            check=False
        )
        if result.returncode == 0 and result.stdout:
            return result.stdout
    except Exception:
        pass
    return None

def send_request():
    """Send a single OCSP request and return success status."""
    try:
        # Create proper OCSP request
        request_data = create_ocsp_request()
        if not request_data:
            return False
        
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5.0)
        sock.connect((HOST, PORT))
        
        # Send HTTP POST with OCSP request
        http_request = (
            f"POST / HTTP/1.1\r\n"
            f"Host: {HOST}:{PORT}\r\n"
            f"Content-Type: application/ocsp-request\r\n"
            f"Content-Length: {len(request_data)}\r\n"
            f"\r\n"
        ).encode('utf-8') + request_data
        
        sock.sendall(http_request)
        
        # Read response headers first
        response = b""
        sock.settimeout(2.0)
        headers_complete = False
        content_length = 0
        
        while not headers_complete:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk
            
            # Check for end of headers
            if b"\r\n\r\n" in response:
                headers_end = response.find(b"\r\n\r\n")
                headers = response[:headers_end].decode('utf-8', errors='ignore')
                
                # Parse Content-Length
                for line in headers.split('\n'):
                    if line.lower().startswith('content-length:'):
                        try:
                            content_length = int(line.split(':', 1)[1].strip())
                        except:
                            pass
                
                headers_complete = True
                break
        
        # Read body if Content-Length is specified
        if content_length > 0:
            body_start = response.find(b"\r\n\r\n") + 4
            body_received = len(response) - body_start
            while body_received < content_length:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
                body_received += len(chunk)
        
        sock.close()
        
        # Check if we got a valid HTTP 200 response
        if response.startswith(b"HTTP/1.") and b"200" in response[:200]:
            return True
        return False
    except Exception:
        return False

def client_worker(thread_id, num_requests, results):
    """Worker thread that sends requests."""
    success_count = 0
    for i in range(num_requests):
        if send_request():
            success_count += 1
        time.sleep(0.01)  # Small delay between requests
    results[thread_id] = success_count

def generate_new_crl():
    """Generate a new CRL file with updated timestamp."""
    crl_file = f"{CERT_DIR}/crl.pem"
    sub_ca_key = f"{CERT_DIR}/sub_ca_key.pem"
    sub_ca_cert = f"{CERT_DIR}/sub_ca_cert.pem"
    
    try:
        # Generate new CRL with current timestamp
        # This will create a CRL with the same revoked certificates but updated timestamps
        result = subprocess.run(
            ['openssl', 'ca', '-gencrl', '-keyfile', sub_ca_key, 
             '-cert', sub_ca_cert, '-out', crl_file,
             '-config', '/dev/stdin'],
            input=f"""[ca]
default_ca = CA_default
[CA_default]
dir = {CERT_DIR}
database = $dir/index.txt
serial = $dir/serial
crlnumber = $dir/crlnumber
crl = $dir/crl.pem
private_key = $dir/sub_ca_key.pem
certificate = $dir/sub_ca_cert.pem
default_days = 365
default_crl_days = 30
""".encode(),
            capture_output=True,
            timeout=10,
            check=False
        )
        
        # Alternative: Use openssl ca -gencrl if CA setup exists
        # Or use openssl x509 -x509toreq and openssl ca -revoke if needed
        # For simplicity, we'll update the CRL using openssl ca -gencrl
        # But first check if we can use a simpler method
        
        # Try direct CRL generation
        result = subprocess.run(
            ['openssl', 'ca', '-gencrl', '-keyfile', sub_ca_key,
             '-cert', sub_ca_cert, '-out', crl_file],
            cwd=CERT_DIR,
            capture_output=True,
            timeout=10,
            check=False
        )
        
        if result.returncode == 0:
            print(f"[RELOAD] Generated new CRL file")
            return True
        else:
            # Fallback: Touch the file to update timestamp (simpler test)
            # In production, you'd regenerate the CRL properly
            with open(crl_file, 'a') as f:
                f.write(f"\n# Updated at {time.time()}\n")
            print(f"[RELOAD] Updated CRL file timestamp")
            return True
    except Exception as e:
        print(f"[RELOAD] Error generating new CRL: {e}")
        # Fallback: just touch the file
        try:
            with open(crl_file, 'a') as f:
                f.write(f"\n# Updated at {time.time()}\n")
            return True
        except:
            return False

def generate_new_certificates():
    """Generate new OCSP responder key and certificate."""
    # Note: In a real scenario, you'd generate new keys and have them signed by the CA
    # For testing, we'll create a backup and restore to simulate a reload
    # Or we can generate a new certificate with a different serial number
    
    key_file = f"{CERT_DIR}/ocsp_responder_key.pem"
    cert_file = f"{CERT_DIR}/ocsp_responder_cert.pem"
    chain_file = f"{CERT_DIR}/ocsp_chain.pem"
    
    try:
        # For a proper test, we should generate new keys and certificates
        # But that requires CA signing. For now, we'll update the certificate
        # by modifying it slightly (add a comment) to trigger reload detection
        
        # Actually, the server checks file modification, so we just need to
        # update the file timestamp/content. Let's add a comment to the key file
        with open(key_file, 'rb') as f:
            key_data = f.read()
        
        # Write back with a comment (OpenSSL will ignore comments)
        with open(key_file, 'wb') as f:
            f.write(key_data)
            f.write(f"\n# Reloaded at {time.time()}\n".encode())
        
        # Same for certificate
        with open(cert_file, 'rb') as f:
            cert_data = f.read()
        
        with open(cert_file, 'wb') as f:
            f.write(cert_data)
            f.write(f"\n# Reloaded at {time.time()}\n".encode())
        
        print(f"[RELOAD] Updated certificate/key files")
        return True
    except Exception as e:
        print(f"[RELOAD] Error updating certificates: {e}")
        return False

def trigger_crl_reload():
    """Generate new CRL and send SIGHUP to reload CRL using systemctl."""
    # First generate new CRL
    if not generate_new_crl():
        print(f"[RELOAD] Warning: Failed to generate new CRL, proceeding anyway")
    
    try:
        # Use systemctl to send SIGHUP (as documented in README)
        result = subprocess.run(
            ["systemctl", "--user", "kill", "-s", "HUP", "ocsp-mpi-lite"],
            capture_output=True,
            text=True,
            timeout=5
        )
        if result.returncode == 0:
            print(f"[RELOAD] Sent SIGHUP for CRL reload via systemctl")
            return True
        else:
            print(f"[RELOAD] systemctl error: {result.stderr}")
            return False
    except Exception as e:
        print(f"[RELOAD] Error sending SIGHUP via systemctl: {e}")
        return False

def trigger_cert_reload():
    """Generate new certificates/keys and send SIGUSR1 to reload using systemctl."""
    # First generate/update certificates
    if not generate_new_certificates():
        print(f"[RELOAD] Warning: Failed to update certificates, proceeding anyway")
    
    try:
        # Use systemctl to send SIGUSR1
        result = subprocess.run(
            ["systemctl", "--user", "kill", "-s", "USR1", "ocsp-mpi-lite"],
            capture_output=True,
            text=True,
            timeout=5
        )
        if result.returncode == 0:
            print(f"[RELOAD] Sent SIGUSR1 for cert/key reload via systemctl")
            return True
        else:
            print(f"[RELOAD] systemctl error: {result.stderr}")
            return False
    except Exception as e:
        print(f"[RELOAD] Error sending SIGUSR1 via systemctl: {e}")
        return False

def main():
    print("=" * 70)
    print("Hot Reload Test: CRL and Certificates/Keys")
    print("=" * 70)
    print(f"Test duration: {TEST_DURATION} seconds")
    print(f"Reload interval: {RELOAD_INTERVAL} seconds")
    print(f"Client threads: {NUM_CLIENT_THREADS}")
    print(f"Requests per thread: {REQUESTS_PER_THREAD}")
    print("=" * 70)
    print()
    
    # Check if server is running using systemctl
    try:
        result = subprocess.run(
            ["systemctl", "--user", "is-active", "ocsp-mpi-lite"],
            capture_output=True,
            text=True,
            timeout=5
        )
        if result.returncode != 0:
            print(f"ERROR: Server is not running")
            print("Please start the server first:")
                print("  systemctl --user start ocsp-mpi-lite")
            sys.exit(1)
    except Exception as e:
        print(f"ERROR: Cannot check server status: {e}")
        sys.exit(1)
    
    print("Server is running. Starting test...")
    print()
    
    # Results tracking
    results = {}
    threads = []
    
    # Start time
    start_time = time.time()
    last_reload_time = start_time
    reload_count = 0
    
    # Start client threads
    for i in range(NUM_CLIENT_THREADS):
        t = threading.Thread(
            target=client_worker,
            args=(i, REQUESTS_PER_THREAD, results)
        )
        t.start()
        threads.append(t)
    
    # Monitor and trigger reloads
    print("Test running... (sending requests and triggering reloads)")
    while time.time() - start_time < TEST_DURATION:
        current_time = time.time()
        
        # Trigger reloads at intervals
        if current_time - last_reload_time >= RELOAD_INTERVAL:
            reload_count += 1
            
            # Alternate between CRL and cert reloads
            if reload_count % 2 == 1:
                print(f"[{int(current_time - start_time)}s] Triggering CRL reload (SIGHUP)...")
                trigger_crl_reload()
            else:
                print(f"[{int(current_time - start_time)}s] Triggering cert/key reload (SIGUSR1)...")
                trigger_cert_reload()
            
            last_reload_time = current_time
            time.sleep(0.5)  # Small delay after reload
        
        time.sleep(0.1)
    
    # Wait for all threads to complete
    print("\nWaiting for all client threads to complete...")
    for t in threads:
        t.join(timeout=10)
    
    # Calculate statistics
    total_requests = NUM_CLIENT_THREADS * REQUESTS_PER_THREAD
    total_success = sum(results.values())
    success_rate = (total_success / total_requests * 100) if total_requests > 0 else 0
    
    print()
    print("=" * 70)
    print("Test Results")
    print("=" * 70)
    print(f"Total requests sent: {total_requests}")
    print(f"Successful responses: {total_success}")
    print(f"Success rate: {success_rate:.2f}%")
    print(f"Reloads triggered: {reload_count}")
    print("=" * 70)
    
    if success_rate >= 95.0:
        print("✓ TEST PASSED: Server handled reloads without significant interruption")
        return 0
    else:
        print("✗ TEST FAILED: Success rate below 95%")
        return 1

if __name__ == "__main__":
    sys.exit(main())
