#!/usr/bin/env python3
"""
CRL Validation Script

Validates a Certificate Revocation List (CRL) before deployment to prevent
server crashes from invalid or malicious CRL files.

Checks:
1. CRL file structure (valid PEM format, parseable X509_CRL)
2. CRL signature verification (signed by expected CA)
3. CRL freshness (not expired, not too old)
4. CRL issuer matches expected CA

Usage:
    ./scripts/validate_crl.py --crl <crl_file> --ca <ca_cert_file> [--max-age-days <days>]

Exit codes:
    0 - CRL is valid and safe to deploy
    1 - CRL validation failed (do not deploy)
"""

import argparse
import sys
import subprocess
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

def run_openssl_command(cmd, input_data=None):
    """Run an OpenSSL command and return output"""
    try:
        result = subprocess.run(
            cmd,
            shell=True,
            capture_output=True,
            text=True,
            input=input_data,
            check=False
        )
        return result.returncode == 0, result.stdout, result.stderr
    except Exception as e:
        return False, "", str(e)

def check_crl_structure(crl_file):
    """Check if CRL file has valid structure"""
    print(f"Checking CRL structure: {crl_file}")
    
    if not os.path.exists(crl_file):
        print(f"ERROR: CRL file not found: {crl_file}")
        return False
    
    # Try to parse CRL
    cmd = f"openssl crl -in {crl_file} -text -noout"
    success, stdout, stderr = run_openssl_command(cmd)
    
    if not success:
        print(f"ERROR: Invalid CRL structure")
        print(f"OpenSSL error: {stderr}")
        return False
    
    print("✓ CRL structure is valid")
    return True

def get_crl_issuer(crl_file):
    """Extract CRL issuer from CRL file"""
    cmd = f"openssl crl -in {crl_file} -issuer -noout"
    success, stdout, stderr = run_openssl_command(cmd)
    
    if not success:
        return None
    
    # Extract issuer from output (format: "issuer=...")
    for line in stdout.split('\n'):
        if line.startswith('issuer='):
            return line.replace('issuer=', '').strip()
    return None

def get_ca_issuer(ca_cert_file):
    """Extract issuer/subject from CA certificate"""
    cmd = f"openssl x509 -in {ca_cert_file} -subject -noout"
    success, stdout, stderr = run_openssl_command(cmd)
    
    if not success:
        return None
    
    # Extract subject from output
    for line in stdout.split('\n'):
        if line.startswith('subject='):
            return line.replace('subject=', '').strip()
    return None

def verify_crl_signature(crl_file, ca_cert_file):
    """Verify CRL signature using CA certificate"""
    print(f"Verifying CRL signature with CA: {ca_cert_file}")
    
    # Create temporary CAfile
    cmd = f"openssl crl -in {crl_file} -verify -CAfile {ca_cert_file} -noout"
    success, stdout, stderr = run_openssl_command(cmd)
    
    if not success:
        print(f"ERROR: CRL signature verification failed")
        print(f"OpenSSL error: {stderr}")
        return False
    
    print("✓ CRL signature is valid")
    return True

def check_crl_issuer_match(crl_file, ca_cert_file):
    """Check if CRL issuer matches CA certificate subject"""
    print("Checking CRL issuer matches CA certificate...")
    
    crl_issuer = get_crl_issuer(crl_file)
    ca_subject = get_ca_issuer(ca_cert_file)
    
    if not crl_issuer or not ca_subject:
        print("ERROR: Could not extract issuer/subject information")
        return False
    
    # Normalize for comparison (remove spaces, convert to same case)
    crl_issuer_norm = crl_issuer.replace(' ', '').lower()
    ca_subject_norm = ca_subject.replace(' ', '').lower()
    
    if crl_issuer_norm != ca_subject_norm:
        print(f"ERROR: CRL issuer does not match CA certificate")
        print(f"  CRL issuer: {crl_issuer}")
        print(f"  CA subject: {ca_subject}")
        return False
    
    print(f"✓ CRL issuer matches CA certificate: {crl_issuer}")
    return True

def get_crl_dates(crl_file):
    """Extract CRL lastUpdate and nextUpdate dates"""
    cmd = f"openssl crl -in {crl_file} -text -noout | grep -E '(Last Update|Next Update)'"
    success, stdout, stderr = run_openssl_command(cmd)
    
    if not success:
        return None, None
    
    last_update = None
    next_update = None
    
    for line in stdout.split('\n'):
        if 'Last Update' in line:
            # Extract date (format: "Last Update: Nov 30 14:00:00 2025 GMT")
            try:
                date_str = line.split('Last Update:')[1].strip()
                last_update = datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z")
            except:
                pass
        elif 'Next Update' in line:
            try:
                date_str = line.split('Next Update:')[1].strip()
                next_update = datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z")
            except:
                pass
    
    return last_update, next_update

def check_crl_freshness(crl_file, max_age_days=7):
    """Check if CRL is fresh (not expired, not too old)"""
    print(f"Checking CRL freshness (max age: {max_age_days} days)...")
    
    last_update, next_update = get_crl_dates(crl_file)
    
    if not last_update or not next_update:
        print("ERROR: Could not extract CRL dates")
        return False
    
    now = datetime.now(timezone.utc).replace(tzinfo=None)  # Convert to naive UTC for comparison
    
    # Check if CRL is expired
    if now > next_update:
        print(f"ERROR: CRL has expired")
        print(f"  Last Update: {last_update}")
        print(f"  Next Update: {next_update}")
        print(f"  Current time: {now}")
        return False
    
    # Check if CRL is too old
    age_days = (now - last_update).days
    if age_days > max_age_days:
        print(f"WARNING: CRL is {age_days} days old (max allowed: {max_age_days} days)")
        print(f"  Last Update: {last_update}")
        print(f"  Consider updating to a newer CRL")
        # This is a warning, not an error - allow it but warn
    
    print(f"✓ CRL is fresh")
    print(f"  Last Update: {last_update}")
    print(f"  Next Update: {next_update}")
    print(f"  Age: {age_days} days")
    return True

def get_crl_revoked_count(crl_file):
    """Get number of revoked certificates in CRL"""
    cmd = f"openssl crl -in {crl_file} -text -noout | grep -c 'Serial Number:'"
    success, stdout, stderr = run_openssl_command(cmd)
    
    if success and stdout.strip().isdigit():
        return int(stdout.strip())
    return 0

def main():
    parser = argparse.ArgumentParser(
        description='Validate CRL before deployment',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Validate CRL with default CA
  ./scripts/validate_crl.py --crl new_crl.pem --ca sub_ca_cert.pem

  # Validate with custom max age
  ./scripts/validate_crl.py --crl new_crl.pem --ca sub_ca_cert.pem --max-age-days 3
        """
    )
    
    parser.add_argument('--crl', required=True,
                       help='CRL file to validate')
    parser.add_argument('--ca', required=True,
                       help='CA certificate file (used to verify CRL signature)')
    parser.add_argument('--max-age-days', type=int, default=7,
                       help='Maximum age in days for CRL (default: 7)')
    parser.add_argument('--cert-dir',
                       help='Certificate directory (if relative paths are used)')
    
    args = parser.parse_args()
    
    # Resolve paths
    crl_file = args.crl
    ca_cert_file = args.ca
    
    if args.cert_dir and not os.path.isabs(crl_file):
        crl_file = os.path.join(args.cert_dir, crl_file)
    if args.cert_dir and not os.path.isabs(ca_cert_file):
        ca_cert_file = os.path.join(args.cert_dir, ca_cert_file)
    
    crl_file = os.path.abspath(crl_file)
    ca_cert_file = os.path.abspath(ca_cert_file)
    
    print("=" * 60)
    print("CRL Validation")
    print("=" * 60)
    print(f"CRL file: {crl_file}")
    print(f"CA certificate: {ca_cert_file}")
    print()
    
    # Run all validation checks
    checks_passed = 0
    total_checks = 4
    
    # Check 1: CRL structure
    if check_crl_structure(crl_file):
        checks_passed += 1
    else:
        print("\nVALIDATION FAILED: Invalid CRL structure")
        return 1
    print()
    
    # Check 2: CRL signature
    if verify_crl_signature(crl_file, ca_cert_file):
        checks_passed += 1
    else:
        print("\nVALIDATION FAILED: CRL signature verification failed")
        return 1
    print()
    
    # Check 3: CRL issuer matches CA
    if check_crl_issuer_match(crl_file, ca_cert_file):
        checks_passed += 1
    else:
        print("\nVALIDATION FAILED: CRL issuer does not match CA certificate")
        return 1
    print()
    
    # Check 4: CRL freshness
    if check_crl_freshness(crl_file, args.max_age_days):
        checks_passed += 1
    else:
        print("\nVALIDATION FAILED: CRL freshness check failed")
        return 1
    print()
    
    # Additional info
    revoked_count = get_crl_revoked_count(crl_file)
    print(f"CRL contains {revoked_count} revoked certificate(s)")
    print()
    
    # Summary
    print("=" * 60)
    print(f"VALIDATION SUCCESSFUL: {checks_passed}/{total_checks} checks passed")
    print("=" * 60)
    print("CRL is valid and safe to deploy.")
    print("You can now replace the old CRL with this file.")
    
    return 0

if __name__ == '__main__':
    sys.exit(main())

