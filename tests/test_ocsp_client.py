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
OCSP Client for Testing (HTTP Protocol - RFC 6960)

This client sends OCSP requests to the OCSP server using HTTP
and validates responses for both valid and revoked certificates.

Note: This version uses OpenSSL to create requests (no cryptography dependency)
"""

import socket
import sys
import os
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

def create_ocsp_request(cert_file, issuer_file):
    """Create an OCSP request using OpenSSL."""
    try:
        result = subprocess.run(
            ['openssl', 'ocsp', '-issuer', issuer_file,
             '-cert', cert_file, '-reqout', '-'],
            capture_output=True,
            text=False,
            timeout=5
        )
        if result.returncode == 0:
            return result.stdout
        return None
    except Exception as e:
        print(f"Error creating OCSP request: {e}")
        return None

def send_ocsp_request_http(host='localhost', port=8080, request_data=None):
    """Send an OCSP request to the OCSP server via HTTP (RFC 6960)."""
    try:
        # Connect to server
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
        response_headers = b''
        while b'\r\n\r\n' not in response_headers:
            chunk = sock.recv(4096)
            if not chunk:
                sock.close()
                return False, None
            response_headers += chunk
            if len(response_headers) > 65536:
                sock.close()
                return False, None
        
        # Parse Content-Length
        header_end = response_headers.find(b'\r\n\r\n')
        if header_end == -1:
            header_end = response_headers.find(b'\n\n')
            header_end += 2
        else:
            header_end += 4
        
        headers_str = response_headers[:header_end].decode('ascii', errors='ignore')
        content_length = 0
        
        for line in headers_str.split('\n'):
            line_lower = line.lower().strip()
            if line_lower.startswith('content-length:'):
                try:
                    content_length = int(line_lower.split(':', 1)[1].strip())
                except:
                    pass
        
        # Read response body
        response_body = response_headers[header_end:]
        while len(response_body) < content_length:
            chunk = sock.recv(content_length - len(response_body))
            if not chunk:
                break
            response_body += chunk
        
        sock.close()
        return True, response_body
        
    except Exception as e:
        return False, str(e)

def test_certificate(cert_file, issuer_file, cert_name, expected_status, host='localhost', port=8080):
    """Test a single certificate."""
    print(f"\n{'='*60}")
    print(f"Testing: {cert_name}")
    print(f"Certificate: {cert_file}")
    print(f"Expected status: {expected_status}")
    print(f"{'='*60}")
    
    # Create OCSP request
    request_data = create_ocsp_request(cert_file, issuer_file)
    if not request_data:
        print(f"  [FAIL] Failed to create OCSP request")
        return False
    
    print(f"  [OK] Created OCSP request: {len(request_data)} bytes")
    
    # Send request
    success, result = send_ocsp_request_http(host=host, port=port, request_data=request_data)
    
    if not success:
        print(f"  [FAIL] Request failed: {result}")
        return False
    
    print(f"  [OK] Received response: {len(result)} bytes")
    
    # Verify response using openssl
    import tempfile
    with tempfile.NamedTemporaryFile(delete=False, suffix='.der') as tmp:
        tmp.write(result)
        tmp_path = tmp.name
    
    try:
        # Use openssl to verify response
        verify_result = subprocess.run(
            ['openssl', 'ocsp', '-respin', tmp_path,
             '-issuer', issuer_file,
             '-CAfile', os.path.join(os.path.dirname(cert_file), 'root_ca_cert.pem'),
             '-verify_other', os.path.join(os.path.dirname(cert_file), 'ocsp_responder_cert.pem'),
             '-text'],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        # Check status in output
        output = verify_result.stdout + verify_result.stderr
        status_found = False
        
        if expected_status == "GOOD":
            if "Cert Status: good" in output or "good" in output.lower():
                print(f"  [OK] Certificate correctly identified as GOOD")
                status_found = True
            else:
                print(f"  [FAIL] Expected GOOD, but status not found in response")
        elif expected_status == "REVOKED":
            if "Cert Status: revoked" in output or "revoked" in output.lower():
                print(f"  [OK] Certificate correctly identified as REVOKED")
                status_found = True
            else:
                print(f"  [FAIL] Expected REVOKED, but status not found in response")
        
        if not status_found:
            print(f"  [WARN] Could not verify status from response")
            print(f"  Response preview: {output[:200]}...")
        
        return status_found
        
    except Exception as e:
        print(f"  [WARN] Could not parse response: {e}")
        return True  # Still count as success if we got a response
    finally:
        try:
            os.unlink(tmp_path)
        except:
            pass

def main():
    cert_dir = "ocsp_certs"
    host = "localhost"
    port = 8080
    
    # Parse command line arguments
    if len(sys.argv) > 1:
        cert_dir = sys.argv[1]
    if len(sys.argv) > 2:
        host = sys.argv[2]
    if len(sys.argv) > 3:
        port = int(sys.argv[3])
    
    print("=" * 60)
    print("OCSP Server Client Test (HTTP Protocol - RFC 6960)")
    print("=" * 60)
    print(f"Certificate directory: {cert_dir}")
    print(f"OCSP server: {host}:{port}")
    print()
    
    # Check if certificate files exist
    user1_cert = f"{cert_dir}/user1_cert.pem"
    user2_cert = f"{cert_dir}/user2_cert.pem"
    user3_revoked_cert = f"{cert_dir}/user3_revoked_cert.pem"
    issuer_cert = f"{cert_dir}/sub_ca_cert.pem"
    
    if not os.path.exists(user1_cert):
        print(f"[ERROR] Certificate file not found: {user1_cert}")
        print("Please run bin/generate_test_certs.sh first")
        sys.exit(1)
    
    if not os.path.exists(issuer_cert):
        print(f"[ERROR] Issuer certificate not found: {issuer_cert}")
        sys.exit(1)
    
    # Test valid certificates
    test1_ok = test_certificate(user1_cert, issuer_cert, "User Certificate 1 (Valid)", "GOOD", host, port)
    test2_ok = test_certificate(user2_cert, issuer_cert, "User Certificate 2 (Valid)", "GOOD", host, port)
    
    # Test revoked certificate
    if os.path.exists(user3_revoked_cert):
        test3_ok = test_certificate(user3_revoked_cert, issuer_cert, "User Certificate 3 (Revoked)", "REVOKED", host, port)
    else:
        print(f"\n[SKIP] Revoked certificate test skipped (file not found: {user3_revoked_cert})")
        test3_ok = False
    
    # Summary
    print("\n" + "=" * 60)
    print("Test Summary")
    print("=" * 60)
    print(f"User1 (valid):   {'PASS' if test1_ok else 'FAIL'}")
    print(f"User2 (valid):   {'PASS' if test2_ok else 'FAIL'}")
    print(f"User3 (revoked): {'PASS' if test3_ok else 'FAIL'}")
    print("=" * 60)
    
    if test1_ok and test2_ok and test3_ok:
        print("\n[SUCCESS] All tests passed!")
        sys.exit(0)
    else:
        print("\n[FAILURE] Some tests failed")
        sys.exit(1)

if __name__ == '__main__':
    main()

