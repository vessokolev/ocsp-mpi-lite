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
Test script to verify X-Real-IP header parsing in OCSP server.
This simulates a reverse proxy forwarding requests with X-Real-IP header.
"""

import socket
import struct
import sys
import time

def create_ocsp_request():
    """Create a minimal OCSP request (DER-encoded)"""
    # Minimal OCSP request: SEQUENCE { version, requestList }
    # This is a simplified request for testing
    ocsp_req = bytes([
        0x30, 0x0c,  # SEQUENCE
        0x02, 0x01, 0x00,  # version INTEGER 0
        0x30, 0x07,  # requestList SEQUENCE OF
        0x30, 0x05,  # RequestItem SEQUENCE
        0x30, 0x03,  # reqCert SEQUENCE
        0x04, 0x01, 0x00  # certID hash (simplified)
    ])
    return ocsp_req

def send_request_with_x_real_ip(host='localhost', port=8080, real_ip='192.168.1.100'):
    """Send HTTP POST request with X-Real-IP header"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect((host, port))
        
        ocsp_data = create_ocsp_request()
        
        # Build HTTP request with X-Real-IP header
        http_request = (
            f"POST /ocsp HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"X-Real-IP: {real_ip}\r\n"
            f"Content-Type: application/ocsp-request\r\n"
            f"Content-Length: {len(ocsp_data)}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode('utf-8')
        
        # Send request
        sock.sendall(http_request + ocsp_data)
        
        # Read response
        response = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk
        
        sock.close()
        
        # Check response
        if b"HTTP/1.1 200" in response or b"HTTP/1.1 500" in response:
            print(f"✓ Request with X-Real-IP: {real_ip} - Response received")
            return True
        else:
            print(f"✗ Request with X-Real-IP: {real_ip} - Invalid response")
            return False
            
    except Exception as e:
        print(f"✗ Error: {e}")
        return False

def send_request_without_x_real_ip(host='localhost', port=8080):
    """Send HTTP POST request without X-Real-IP header (should use socket IP)"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect((host, port))
        
        ocsp_data = create_ocsp_request()
        
        # Build HTTP request without X-Real-IP header
        http_request = (
            f"POST /ocsp HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Content-Type: application/ocsp-request\r\n"
            f"Content-Length: {len(ocsp_data)}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode('utf-8')
        
        # Send request
        sock.sendall(http_request + ocsp_data)
        
        # Read response
        response = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk
        
        sock.close()
        
        # Check response
        if b"HTTP/1.1 200" in response or b"HTTP/1.1 500" in response:
            print(f"✓ Request without X-Real-IP - Response received (should use socket IP)")
            return True
        else:
            print(f"✗ Request without X-Real-IP - Invalid response")
            return False
            
    except Exception as e:
        print(f"✗ Error: {e}")
        return False

if __name__ == "__main__":
    host = sys.argv[1] if len(sys.argv) > 1 else 'localhost'
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8080
    
    print(f"Testing X-Real-IP header parsing on {host}:{port}")
    print("=" * 60)
    
    # Test 1: Request with X-Real-IP header
    print("\nTest 1: Request with X-Real-IP header")
    result1 = send_request_with_x_real_ip(host, port, "10.0.0.50")
    
    time.sleep(0.5)
    
    # Test 2: Request with different X-Real-IP
    print("\nTest 2: Request with different X-Real-IP")
    result2 = send_request_with_x_real_ip(host, port, "172.16.0.100")
    
    time.sleep(0.5)
    
    # Test 3: Request without X-Real-IP header
    print("\nTest 3: Request without X-Real-IP header")
    result3 = send_request_without_x_real_ip(host, port)
    
    time.sleep(0.5)
    
    # Test 4: Request with IPv6 X-Real-IP header (full format)
    print("\nTest 4: Request with IPv6 X-Real-IP (full format)")
    result4 = send_request_with_x_real_ip(host, port, "2001:0db8:85a3:0000:0000:8a2e:0370:7334")
    
    time.sleep(0.5)
    
    # Test 5: Request with IPv6 X-Real-IP header (compressed format)
    print("\nTest 5: Request with IPv6 X-Real-IP (compressed format)")
    result5 = send_request_with_x_real_ip(host, port, "2001:db8:85a3::8a2e:370:7334")
    
    time.sleep(0.5)
    
    # Test 6: Request with IPv6 X-Real-IP header (localhost)
    print("\nTest 6: Request with IPv6 X-Real-IP (localhost)")
    result6 = send_request_with_x_real_ip(host, port, "::1")
    
    time.sleep(0.5)
    
    # Test 7: Request with IPv6 X-Real-IP header (link-local)
    print("\nTest 7: Request with IPv6 X-Real-IP (link-local)")
    result7 = send_request_with_x_real_ip(host, port, "fe80::1")
    
    print("\n" + "=" * 60)
    if result1 and result2 and result3 and result4 and result5 and result6 and result7:
        print("✓ All tests passed!")
        print("\nNote: Check server logs (with debug mode enabled) to verify")
        print("      that X-Real-IP is being parsed and logged correctly.")
        print("      IPv4 and IPv6 addresses should both be handled properly.")
        sys.exit(0)
    else:
        print("✗ Some tests failed")
        sys.exit(1)

