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
OCSP Correctness Test using OpenSSL

This test verifies:
1. Certificate status (good/revoked) is correctly reported
2. Certificate chain is included in the response
3. Nonce is enforced (request nonce matches response nonce)
4. Response signature is valid

Uses OpenSSL command-line tools for verification.
"""

import subprocess
import sys
import os
import socket
import tempfile
import argparse

def create_ocsp_request_with_nonce(cert_file, issuer_file, nonce=True):
    """Create an OCSP request using OpenSSL with optional nonce."""
    cmd = ['openssl', 'ocsp', '-issuer', issuer_file, '-cert', cert_file, '-reqout', '-']
    if nonce:
        cmd.append('-nonce')
    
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
    """Send an OCSP request to the OCSP server via HTTP (RFC 6960)."""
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
        
        # Receive HTTP response headers
        response_headers = b''
        while b'\r\n\r\n' not in response_headers:
            chunk = sock.recv(4096)
            if not chunk:
                sock.close()
                return False, None, None
            response_headers += chunk
            if len(response_headers) > 65536:
                sock.close()
                return False, None, None
        
        # Parse Content-Length
        header_end = response_headers.find(b'\r\n\r\n')
        if header_end == -1:
            header_end = response_headers.find(b'\n\n')
            header_end += 2
        else:
            header_end += 4
        
        headers_str = response_headers[:header_end].decode('ascii', errors='ignore')
        content_length = 0
        status_code = None
        
        for line in headers_str.split('\n'):
            line_lower = line.lower().strip()
            if line_lower.startswith('content-length:'):
                try:
                    content_length = int(line_lower.split(':', 1)[1].strip())
                except:
                    pass
            elif line_lower.startswith('http/'):
                # Parse status line: HTTP/1.1 200 OK
                parts = line.split()
                if len(parts) >= 2:
                    try:
                        status_code = int(parts[1])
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
        return True, response_body, status_code
        
    except Exception as e:
        return False, str(e), None

def extract_nonce_from_request(request_file):
    """Extract nonce from OCSP request using OpenSSL."""
    try:
        result = subprocess.run(
            ['openssl', 'ocsp', '-reqin', request_file, '-text'],
            capture_output=True,
            text=True,
            timeout=5,
            check=True
        )
        output = result.stdout + result.stderr
        # Look for nonce in output
        for line in output.split('\n'):
            if 'Nonce:' in line or 'nonce:' in line.lower():
                # Extract hex value
                parts = line.split()
                for part in parts:
                    if len(part) > 10 and all(c in '0123456789ABCDEFabcdef' for c in part):
                        return part
        return None
    except:
        return None

def verify_ocsp_response(response_file, request_file, issuer_file, root_ca_file, responder_cert_file, expected_status):
    """Verify OCSP response using OpenSSL."""
    results = {
        'status_correct': False,
        'chain_present': False,
        'nonce_matches': False,
        'signature_valid': False,
        'details': {}
    }
    
    # Verify response structure and status
    try:
        verify_cmd = [
            'openssl', 'ocsp', '-respin', response_file,
            '-issuer', issuer_file,
            '-CAfile', root_ca_file,
            '-verify_other', responder_cert_file,
            '-text'
        ]
        
        result = subprocess.run(
            verify_cmd,
            capture_output=True,
            text=True,
            timeout=10,
            check=False
        )
        
        output = result.stdout + result.stderr
        
        # Check certificate status
        if expected_status == "GOOD":
            if "Cert Status: good" in output or "good" in output.lower():
                results['status_correct'] = True
                results['details']['status'] = "GOOD (correct)"
            else:
                results['details']['status'] = f"Expected GOOD, got: {output[:200]}"
        elif expected_status == "REVOKED":
            if "Cert Status: revoked" in output or "revoked" in output.lower():
                results['status_correct'] = True
                results['details']['status'] = "REVOKED (correct)"
            else:
                results['details']['status'] = f"Expected REVOKED, got: {output[:200]}"
        
        # Check if chain is present (look for certificate count or chain info)
        if "Certificate Chain" in output or "chain" in output.lower():
            results['chain_present'] = True
            results['details']['chain'] = "Present"
        else:
            # Check if certificates are included (OCSP_NOCERTS flag not used)
            # Look for certificate serial numbers or issuer info
            if "Issuer:" in output or "Serial Number:" in output:
                results['chain_present'] = True
                results['details']['chain'] = "Present (certificates found)"
            else:
                results['details']['chain'] = "Not found in response"
        
        # Check signature validity
        if "Response verify OK" in output or "verify OK" in output.lower():
            results['signature_valid'] = True
            results['details']['signature'] = "Valid"
        elif "Response verify FAILED" in output or "verify FAILED" in output.lower():
            results['details']['signature'] = "FAILED"
        else:
            results['details']['signature'] = "Unknown"
        
        # Extract nonce from response
        response_nonce = None
        for line in output.split('\n'):
            if 'Nonce:' in line or 'nonce:' in line.lower():
                parts = line.split()
                for part in parts:
                    if len(part) > 10 and all(c in '0123456789ABCDEFabcdef' for c in part):
                        response_nonce = part
                        break
                if response_nonce:
                    break
        
        # Extract nonce from request
        request_nonce = extract_nonce_from_request(request_file)
        
        # Compare nonces
        if request_nonce and response_nonce:
            if request_nonce.lower() == response_nonce.lower():
                results['nonce_matches'] = True
                results['details']['nonce'] = f"Matches: {request_nonce[:16]}..."
            else:
                results['details']['nonce'] = f"Mismatch: req={request_nonce[:16]}..., resp={response_nonce[:16]}..."
        elif request_nonce and not response_nonce:
            results['details']['nonce'] = "Request has nonce but response doesn't"
        elif not request_nonce and response_nonce:
            results['details']['nonce'] = "Response has nonce but request doesn't"
        else:
            results['details']['nonce'] = "No nonce in request or response"
        
        results['details']['full_output'] = output
        
    except Exception as e:
        results['details']['error'] = str(e)
    
    return results

def test_certificate(cert_file, issuer_file, cert_name, expected_status, cert_dir, host='localhost', port=8080, use_nonce=True):
    """Test a single certificate."""
    print(f"\n{'='*70}")
    print(f"Testing: {cert_name}")
    print(f"Certificate: {cert_file}")
    print(f"Expected status: {expected_status}")
    print(f"Nonce: {'enabled' if use_nonce else 'disabled'}")
    print(f"{'='*70}")
    
    # Create OCSP request
    request_data = create_ocsp_request_with_nonce(cert_file, issuer_file, nonce=use_nonce)
    if not request_data:
        print(f"  [FAIL] Failed to create OCSP request")
        return False
    
    print(f"  [OK] Created OCSP request: {len(request_data)} bytes")
    
    # Save request to temp file for nonce extraction
    with tempfile.NamedTemporaryFile(delete=False, suffix='.req') as tmp_req:
        tmp_req.write(request_data)
        tmp_req_path = tmp_req.name
    
    # Send request
    success, response_data, status_code = send_ocsp_request_http(host=host, port=port, request_data=request_data)
    
    if not success:
        print(f"  [FAIL] Request failed: {response_data}")
        os.unlink(tmp_req_path)
        return False
    
    if status_code != 200:
        print(f"  [FAIL] HTTP status code: {status_code} (expected 200)")
        os.unlink(tmp_req_path)
        return False
    
    print(f"  [OK] Received HTTP 200 response: {len(response_data)} bytes")
    
    # Save response to temp file
    with tempfile.NamedTemporaryFile(delete=False, suffix='.resp') as tmp_resp:
        tmp_resp.write(response_data)
        tmp_resp_path = tmp_resp.name
    
    # Prepare file paths
    root_ca_file = os.path.join(cert_dir, 'root_ca_cert.pem')
    responder_cert_file = os.path.join(cert_dir, 'ocsp_responder_cert.pem')
    
    if not os.path.exists(root_ca_file):
        print(f"  [FAIL] Root CA file not found: {root_ca_file}")
        os.unlink(tmp_req_path)
        os.unlink(tmp_resp_path)
        return False
    
    if not os.path.exists(responder_cert_file):
        print(f"  [FAIL] Responder cert file not found: {responder_cert_file}")
        os.unlink(tmp_req_path)
        os.unlink(tmp_resp_path)
        return False
    
    # Verify response
    results = verify_ocsp_response(
        tmp_resp_path, tmp_req_path, issuer_file, root_ca_file, responder_cert_file, expected_status
    )
    
    # Print results
    all_passed = True
    
    print(f"\n  Verification Results:")
    print(f"    Status correct:     {'[PASS]' if results['status_correct'] else '[FAIL]'}")
    if not results['status_correct']:
        print(f"      {results['details'].get('status', 'Unknown')}")
        all_passed = False
    
    print(f"    Chain present:      {'[PASS]' if results['chain_present'] else '[FAIL]'}")
    if not results['chain_present']:
        print(f"      {results['details'].get('chain', 'Unknown')}")
        all_passed = False
    
    print(f"    Nonce matches:      {'[PASS]' if results['nonce_matches'] else '[FAIL]'}")
    if not results['nonce_matches']:
        print(f"      {results['details'].get('nonce', 'Unknown')}")
        if use_nonce:
            all_passed = False
    
    print(f"    Signature valid:    {'[PASS]' if results['signature_valid'] else '[FAIL]'}")
    if not results['signature_valid']:
        print(f"      {results['details'].get('signature', 'Unknown')}")
        all_passed = False
    
    # Cleanup
    os.unlink(tmp_req_path)
    os.unlink(tmp_resp_path)
    
    if all_passed:
        print(f"\n  [PASS] All checks passed for {cert_name}")
    else:
        print(f"\n  [FAIL] Some checks failed for {cert_name}")
        if 'full_output' in results['details']:
            print(f"\n  OpenSSL output (first 500 chars):")
            print(f"    {results['details']['full_output'][:500]}...")
    
    return all_passed

def main():
    parser = argparse.ArgumentParser(description='Test OCSP server correctness with OpenSSL')
    parser.add_argument('--host', default='localhost', help='OCSP server host (default: localhost)')
    parser.add_argument('--port', type=int, default=8080, help='OCSP server port (default: 8080)')
    parser.add_argument('--cert-dir', default='ocsp_certs_256', help='Certificate directory (default: ocsp_certs_256)')
    parser.add_argument('--no-nonce', action='store_true', help='Disable nonce in requests (for testing)')
    
    args = parser.parse_args()
    
    cert_dir = args.cert_dir
    if not os.path.isdir(cert_dir):
        print(f"Error: Certificate directory not found: {cert_dir}")
        sys.exit(1)
    
    # Test certificates
    issuer_file = os.path.join(cert_dir, 'sub_ca_cert.pem')
    
    test_cases = [
        {
            'cert': os.path.join(cert_dir, 'user1_cert.pem'),
            'name': 'User1 Certificate (Valid)',
            'status': 'GOOD'
        },
        {
            'cert': os.path.join(cert_dir, 'user2_cert.pem'),
            'name': 'User2 Certificate (Valid)',
            'status': 'GOOD'
        },
        {
            'cert': os.path.join(cert_dir, 'user3_revoked_cert.pem'),
            'name': 'User3 Certificate (Revoked)',
            'status': 'REVOKED'
        }
    ]
    
    # Verify issuer file exists
    if not os.path.exists(issuer_file):
        print(f"Error: Issuer certificate not found: {issuer_file}")
        sys.exit(1)
    
    print("="*70)
    print("OCSP Server Correctness Test")
    print("="*70)
    print(f"Server: {args.host}:{args.port}")
    print(f"Certificate directory: {cert_dir}")
    print(f"Nonce enforcement: {'enabled' if not args.no_nonce else 'disabled'}")
    print("="*70)
    
    results = []
    for test_case in test_cases:
        if not os.path.exists(test_case['cert']):
            print(f"\n[SKIP] Certificate not found: {test_case['cert']}")
            continue
        
        passed = test_certificate(
            test_case['cert'],
            issuer_file,
            test_case['name'],
            test_case['status'],
            cert_dir,
            host=args.host,
            port=args.port,
            use_nonce=not args.no_nonce
        )
        results.append((test_case['name'], passed))
    
    # Summary
    print("\n" + "="*70)
    print("Test Summary")
    print("="*70)
    
    passed_count = sum(1 for _, p in results if p)
    total_count = len(results)
    
    for name, passed in results:
        status = "[PASS]" if passed else "[FAIL]"
        print(f"  {status} {name}")
    
    print(f"\nTotal: {passed_count}/{total_count} tests passed")
    
    if passed_count == total_count:
        print("\n[SUCCESS] All tests passed!")
        sys.exit(0)
    else:
        print("\n[FAILURE] Some tests failed")
        sys.exit(1)

if __name__ == '__main__':
    main()

