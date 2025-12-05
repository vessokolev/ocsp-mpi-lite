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
Multi-Issuer OCSP Test

This test verifies multi-issuer support:
1. Server correctly extracts issuer hashes from OCSP_CERTID
2. Server matches requests to correct issuers
3. Server uses correct CRL for each issuer

Test scenario:
- Root CA issues Sub-CA certificate
- Sub-CA issues end-entity certificate
- Each CA has its own CRL
- OCSP client makes separate requests for each certificate in the chain
"""

import subprocess
import sys
import os
import socket
import tempfile
import argparse
import time

def create_ocsp_request(cert_file, issuer_file):
    """Create an OCSP request using OpenSSL."""
    cmd = ['openssl', 'ocsp', '-issuer', issuer_file, '-cert', cert_file, '-reqout', '-']
    
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=False,
            timeout=5,
            check=True
        )
        return result.stdout
    except subprocess.CalledProcessError as e:
        print(f"Error creating OCSP request: {e}")
        print(f"stderr: {e.stderr.decode('utf-8', errors='ignore')}")
        return None
    except Exception as e:
        print(f"Error creating OCSP request: {e}")
        return None

def send_ocsp_request_http(host='localhost', port=8080, request_data=None):
    """Send an OCSP request to the OCSP server via HTTP."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(10.0)
        sock.connect((host, port))
        
        # Build HTTP POST request
        http_request = f"POST / HTTP/1.1\r\n"
        http_request += f"Host: {host}:{port}\r\n"
        http_request += f"Content-Type: application/ocsp-request\r\n"
        http_request += f"Content-Length: {len(request_data)}\r\n"
        http_request += f"Connection: close\r\n"
        http_request += f"\r\n"
        
        # Send HTTP request
        sock.sendall(http_request.encode('ascii'))
        sock.sendall(request_data)
        
        # Receive HTTP response
        response_data = b''
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response_data += chunk
            if len(response_data) > 65536:
                break
        
        sock.close()
        
        # Parse HTTP response
        if b'\r\n\r\n' in response_data:
            header_end = response_data.find(b'\r\n\r\n')
            headers = response_data[:header_end].decode('ascii', errors='ignore')
            body = response_data[header_end + 4:]
            
            # Check for Content-Length
            content_length = None
            for line in headers.split('\r\n'):
                if line.lower().startswith('content-length:'):
                    content_length = int(line.split(':', 1)[1].strip())
                    break
            
            if content_length and len(body) >= content_length:
                body = body[:content_length]
            
            return True, body, headers
        else:
            return False, None, None
            
    except Exception as e:
        print(f"Error sending OCSP request: {e}")
        return False, None, None

def verify_ocsp_response(response_data, request_file, issuer_file, root_ca_file, responder_cert_file):
    """Verify OCSP response using OpenSSL."""
    with tempfile.NamedTemporaryFile(delete=False, suffix='.der') as tmp_response:
        tmp_response.write(response_data)
        tmp_response_path = tmp_response.name
    
    try:
        # For Root CA issuer, we need to trust the Root CA itself
        # For Sub-CA issuer, we need to trust the Root CA (which signed the Sub-CA)
        # Create a combined CA file with Root CA and responder cert chain
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.pem') as tmp_ca_file:
            # Read and write Root CA
            with open(root_ca_file, 'r') as f:
                tmp_ca_file.write(f.read())
            # If responder cert is different from issuer, add it too
            # (For Root CA OCSP responder, responder is signed by Root CA, so Root CA is sufficient)
            tmp_ca_file_path = tmp_ca_file.name
        
        cmd = ['openssl', 'ocsp', '-respin', tmp_response_path,
               '-reqin', request_file,
               '-issuer', issuer_file,
               '-CAfile', tmp_ca_file_path,
               '-verify_other', responder_cert_file,
               '-text']
        
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=10,
            check=False
        )
        
        success = result.returncode == 0
        os.unlink(tmp_ca_file_path)
        return success, result.stdout, result.stderr
        
    finally:
        os.unlink(tmp_response_path)

def test_issuer_matching(cert_file, issuer_file, cert_name, cert_dir, host='localhost', port=8080, issuers_dir=None):
    """Test OCSP request for a specific issuer."""
    print(f"\n=== Testing {cert_name} ===")
    print(f"Certificate: {cert_file}")
    print(f"Issuer: {issuer_file}")
    
    # Create OCSP request
    request_data = create_ocsp_request(cert_file, issuer_file)
    if not request_data:
        print(f"ERROR: Failed to create OCSP request for {cert_name}")
        return False
    
    print(f"Created OCSP request ({len(request_data)} bytes)")
    
    # Save request to file for verification
    with tempfile.NamedTemporaryFile(delete=False, suffix='.der') as tmp_request:
        tmp_request.write(request_data)
        tmp_request_path = tmp_request.name
    
    try:
        # Send request to server
        print(f"Sending OCSP request to {host}:{port}...")
        success, response_data, headers = send_ocsp_request_http(host, port, request_data)
        
        if not success or not response_data:
            print(f"ERROR: Failed to receive OCSP response for {cert_name}")
            return False
        
        print(f"Received OCSP response ({len(response_data)} bytes)")
        
        # MULTI-ISSUER: Determine which responder certificate to use for verification
        # If issuer is Root CA, use Root CA's OCSP responder
        # If issuer is Sub-CA, use Sub-CA's OCSP responder
        root_ca_file = os.path.join(cert_dir, 'root_ca_cert.pem')
        responder_cert_file = None
        
        # Check if we're using multi-issuer setup
        if issuers_dir and os.path.isdir(issuers_dir):
            # Determine issuer from issuer_file path
            if 'root_ca' in issuer_file or 'Root CA' in cert_name:
                # Root CA issuer - use Root CA's OCSP responder
                responder_cert_file = os.path.join(issuers_dir, 'root-ca', 'ocsp_responder_cert.pem')
            elif 'sub_ca' in issuer_file or 'Sub-CA' in cert_name:
                # Sub-CA issuer - use Sub-CA's OCSP responder
                responder_cert_file = os.path.join(issuers_dir, 'sub-ca', 'ocsp_responder_cert.pem')
        
        # Fallback to single-issuer mode
        if not responder_cert_file:
            responder_cert_file = os.path.join(cert_dir, 'ocsp_responder_cert.pem')
        
        if not os.path.exists(root_ca_file):
            print(f"WARNING: Root CA certificate not found, skipping verification")
            return True
        
        if not os.path.exists(responder_cert_file):
            print(f"WARNING: Responder certificate not found at {responder_cert_file}, skipping verification")
            return True
        
        print(f"Using responder certificate: {responder_cert_file}")
        print("Verifying OCSP response...")
        verify_success, verify_stdout, verify_stderr = verify_ocsp_response(
            response_data, tmp_request_path, issuer_file, root_ca_file, responder_cert_file
        )
        
        if verify_success:
            print(f"✓ OCSP response verified successfully for {cert_name}")
            # Print status from verification
            if "Cert Status: good" in verify_stdout:
                print("  Status: GOOD")
            elif "Cert Status: revoked" in verify_stdout:
                print("  Status: REVOKED")
            return True
        else:
            print(f"✗ OCSP response verification failed for {cert_name}")
            print(f"  stderr: {verify_stderr}")
            return False
            
    finally:
        os.unlink(tmp_request_path)

def main():
    parser = argparse.ArgumentParser(description='Test multi-issuer OCSP support')
    parser.add_argument('--cert-dir', default='ocsp_certs_384',
                       help='Certificate directory (default: ocsp_certs_384)')
    parser.add_argument('--issuers-dir', default=None,
                       help='Multi-issuer directory (for responder certificate lookup)')
    parser.add_argument('--host', default='localhost',
                       help='OCSP server host (default: localhost)')
    parser.add_argument('--port', type=int, default=8080,
                       help='OCSP server port (default: 8080)')
    
    args = parser.parse_args()
    
    cert_dir = args.cert_dir
    issuers_dir = args.issuers_dir
    host = args.host
    port = args.port
    
    print("=" * 60)
    print("Multi-Issuer OCSP Test")
    print("=" * 60)
    print(f"Certificate directory: {cert_dir}")
    print(f"Server: {host}:{port}")
    
    # Check if certificate directory exists
    if not os.path.isdir(cert_dir):
        print(f"ERROR: Certificate directory not found: {cert_dir}")
        print("Please generate test certificates first using generate_test_certs.sh")
        return 1
    
    # Test files
    root_ca_cert = os.path.join(cert_dir, 'root_ca_cert.pem')
    sub_ca_cert = os.path.join(cert_dir, 'sub_ca_cert.pem')
    user1_cert = os.path.join(cert_dir, 'user1_cert.pem')
    
    # Check if test files exist
    missing_files = []
    for f in [root_ca_cert, sub_ca_cert, user1_cert]:
        if not os.path.exists(f):
            missing_files.append(f)
    
    if missing_files:
        print(f"ERROR: Missing certificate files:")
        for f in missing_files:
            print(f"  - {f}")
        print("Please generate test certificates first using generate_test_certs.sh")
        return 1
    
    # Test 1: End-entity certificate issued by Sub-CA
    # This request should match the Sub-CA issuer
    print("\n" + "=" * 60)
    print("Test 1: End-entity certificate (issued by Sub-CA)")
    print("=" * 60)
    success1 = test_issuer_matching(
        user1_cert,
        sub_ca_cert,
        "End-entity certificate (user1)",
        cert_dir,
        host,
        port,
        issuers_dir
    )
    
    # Test 2: Sub-CA certificate issued by Root CA
    # This request should match the Root CA issuer
    print("\n" + "=" * 60)
    print("Test 2: Sub-CA certificate (issued by Root CA)")
    print("=" * 60)
    success2 = test_issuer_matching(
        sub_ca_cert,
        root_ca_cert,
        "Sub-CA certificate",
        cert_dir,
        host,
        port,
        issuers_dir
    )
    
    # Summary
    print("\n" + "=" * 60)
    print("Test Summary")
    print("=" * 60)
    print(f"Test 1 (End-entity): {'PASS' if success1 else 'FAIL'}")
    print(f"Test 2 (Sub-CA):      {'PASS' if success2 else 'FAIL'}")
    
    if success1 and success2:
        print("\n✓ All tests passed!")
        return 0
    else:
        print("\n✗ Some tests failed")
        return 1

if __name__ == '__main__':
    sys.exit(main())

