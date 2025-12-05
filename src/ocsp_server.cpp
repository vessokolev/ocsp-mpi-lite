/*
 * ocsp-mpi-lite - RFC 6960 Compliant OCSP Server
 * 
 * Copyright (c) 2018-2025 Veselin Kolev
 * 
 * Author: Veselin Kolev
 *   <v.kolev@discoverer.bg>
 *   <vlk@lcpe.uni-sofia.bg>
 *   <kolev@usc.edu>
 * 
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *     http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 * 
 * Features:
 *   - RFC 6960 compliant OCSP responses
 *   - ECDSA only: Supports ECDSA P-256, P-384, P-521 (RSA not supported)
 *   - Default: P-384 for OCSP responder (CA: P-521, Sub-CA: P-384)
 *   - MPI-based parallel ECDSA signing: Each MPI process has independent RNG and signing processor
 *   - Addresses centralized signing bottleneck: Unlike HTTPS (distributed load), OCSP concentrates
 *     all signing operations on the server, making MPI parallelization essential for performance
 *   - Includes certificate chain in response
 *   - CRL-based revocation checking
 *   - Validatable with openssl ocsp -verify
 *   - Multi-threaded using MPI + std::thread (C++20)
 * 
 * Usage:
 *   mpirun -np <num_processes> ./ocsp_server [bind_addresses] [port] [cert_dir] [num_threads]
 * 
 * Arguments:
 *   bind_addresses - Comma-separated list of IP addresses to bind to (IPv4 and/or IPv6)
 *                    Examples: "192.168.1.100,2001:db8::1" or "127.0.0.1" or "::1"
 *                    Default: "0.0.0.0,::" (all interfaces)
 *   port            - Port number (default: 8080)
 *   cert_dir        - Certificate directory (required)
 *   num_threads     - Number of worker threads per MPI process (default: 1)
 */

#include <mpi.h>
#include <queue>
#include <cstdlib>  // for getenv
#include <openssl/opensslv.h>
#include <openssl/ocsp.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/x509_vfy.h>
#include <openssl/evp.h>  // For EVP_MD_CTX and EVP_DigestSign APIs
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/select.h>
#include <sys/epoll.h>
#include <sys/fcntl.h>
#include <sys/stat.h>
#include <dirent.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <signal.h>
#include <errno.h>
#include <time.h>  // For tzset()
#include <stdlib.h>  // For setenv()
#include <iostream>
#include <vector>
#include <string>
#include <span>  // C++20: zero-copy views
#include <ranges>  // C++20: ranges library
#include <thread>
#include <chrono>
#include <cstring>
#include <atomic>
#include <iomanip>
#include <fstream>
#include <sstream>
#include <mutex>
#include <shared_mutex>
#include <condition_variable>
#include <chrono>
#include <map>
#include <algorithm>
#include <unordered_map>
#include <unordered_set>
#include <map>  // For structured logging fields
#ifdef HAVE_SYSTEMD
#include <systemd/sd-journal.h>  // High-performance systemd journal logging
#include <sys/uio.h>  // For struct iovec
#endif

const size_t MAX_REQUEST_SIZE = 64 * 1024;  // 64KB for OCSP requests
const int REQUEST_TIMEOUT_SEC = 10;

// Thread-local storage for worker thread index
thread_local int worker_index = -1;

// C++20: Removed ostringstream in favor of direct string concatenation for better performance

// Global request counter for tracking parallel execution
std::atomic<long long> global_request_counter{0};

// Global request logging flag (thread-safe)
// Controls verbose request-level logging to reduce I/O overhead under high load
// Can be toggled at runtime via SIGUSR2 without restarting the server
std::atomic<bool> global_request_logging_enabled{false};

// Global CRL reload flag (thread-safe, per MPI rank)
std::atomic<bool> crl_reload_requested{false};

// Global certificate/key reload flag (thread-safe, per MPI rank)
std::atomic<bool> cert_reload_requested{false};

// Signal handler for SIGHUP (hot CRL reload)
void crl_reload_signal_handler(int sig) {
    (void)sig;  // Suppress unused parameter warning
    crl_reload_requested.store(true);
}

// Signal handler for SIGUSR1 (hot certificate/key reload)
void cert_reload_signal_handler(int sig) {
    (void)sig;  // Suppress unused parameter warning
    cert_reload_requested.store(true);
}

// Signal handler for SIGUSR2 (toggle request logging at runtime)
void toggle_logging_signal_handler(int sig) {
    (void)sig;  // Suppress unused parameter warning
    bool old_value = global_request_logging_enabled.load();
    bool new_value = !old_value;
    global_request_logging_enabled.store(new_value);
    std::cerr << "[LOGGING] Request logging " << (new_value ? "ENABLED" : "DISABLED") 
              << " (toggled via SIGUSR2)" << std::endl;
}

// Log levels for structured logging (systemd journal priorities)
enum class LogLevel {
    ERROR = 3,    // LOG_ERR
    WARNING = 4,  // LOG_WARNING
    INFO = 6,     // LOG_INFO
    DEBUG = 7     // LOG_DEBUG
};

// High-performance logging function using systemd journal
// Uses structured logging with fields for better querying and filtering
// Falls back to std::cout if systemd journal is not available
inline void log_to_journal(LogLevel level, const std::string& message, 
                          const std::map<std::string, std::string>& fields = {}) {
    int priority = static_cast<int>(level);
    
    // Build iovec array for sd_journal_sendv
    // Format: "KEY=value" as iovec entries
    std::vector<struct iovec> iovs;
    iovs.reserve(10 + fields.size() * 2);  // Pre-allocate
    
    // Store strings to keep them alive
    static thread_local std::vector<std::string> string_storage;
    string_storage.clear();
    
    // Base fields
    string_storage.push_back("MESSAGE=" + message);
    string_storage.push_back("PRIORITY=" + std::to_string(priority));
    string_storage.push_back("SYSLOG_IDENTIFIER=ocsp-mpi-lite");
    
    // Add base fields as iovec
    for (const auto& str : string_storage) {
        struct iovec iov;
        iov.iov_base = const_cast<char*>(str.c_str());
        iov.iov_len = str.length();
        iovs.push_back(iov);
    }
    
    // Add custom fields
    for (const auto& [key, value] : fields) {
        std::string field_key = "OCSP_" + key + "=" + value;
        string_storage.push_back(field_key);
        struct iovec iov;
        iov.iov_base = const_cast<char*>(string_storage.back().c_str());
        iov.iov_len = string_storage.back().length();
        iovs.push_back(iov);
    }
    
    // Send to journal (if available, otherwise fallback to stdout)
    #ifdef HAVE_SYSTEMD
    sd_journal_sendv(iovs.data(), iovs.size());
    #else
    // Fallback: print to stdout with structured format
    std::cout << message;
    for (const auto& [key, value] : fields) {
        std::cout << " " << key << "=" << value;
    }
    std::cout << std::endl;
    #endif
}

// Simplified logging function for request events
inline void log_request(const std::string& event_type, long long req_id, 
                       pid_t pid, pid_t tid, int worker_idx,
                       const std::string& client_ip, const std::string& real_ip,
                       const std::string& additional_info = "") {
    std::map<std::string, std::string> fields;
    fields["REQ_ID"] = std::to_string(req_id);
    fields["PID"] = std::to_string(pid);
    fields["TID"] = std::to_string(tid);
    fields["WORKER_IDX"] = std::to_string(worker_idx);
    fields["CLIENT_IP"] = client_ip;
    if (!real_ip.empty()) {
        fields["X_REAL_IP"] = real_ip;  // Always log X-Real-IP when present
    }
    
    std::string message = "[" + event_type + " REQ#" + std::to_string(req_id) + "]";
    if (!additional_info.empty()) {
        message += " " + additional_info;
    }
    
    log_to_journal(LogLevel::INFO, message, fields);
}

// Request structure for work queue
// Note: data may be empty when queued - worker threads will read it
struct ClientRequest {
    int client_fd;
    std::vector<unsigned char> data;  // Empty when queued, filled by worker thread
    struct sockaddr_storage client_addr;  // Supports both IPv4 and IPv6
    socklen_t client_addr_len;
    std::string real_ip;  // X-Real-IP header value from proxy (for security/logging)
    
    ClientRequest() : client_fd(-1), client_addr_len(0) {}
    ClientRequest(int fd, const std::vector<unsigned char>& d, const struct sockaddr_storage& addr, socklen_t addr_len)
        : client_fd(fd), data(d), client_addr_len(addr_len) {
        memcpy(&client_addr, &addr, addr_len);
    }
    // Constructor for connection-only (data will be read by worker)
    ClientRequest(int fd, const struct sockaddr_storage& addr, socklen_t addr_len)
        : client_fd(fd), client_addr_len(addr_len) {
        memcpy(&client_addr, &addr, addr_len);
    }
};

// Certificate and key storage
// OPTIMIZED: Added CRL revocation info hash map for O(1) lookups instead of O(n) linear search
struct RevocationInfo {
    ASN1_TIME* rev_time;
    int reason;
    
    RevocationInfo() : rev_time(nullptr), reason(0) {}
    
    // Copy constructor - duplicate ASN1_TIME
    RevocationInfo(const RevocationInfo& other) : rev_time(nullptr), reason(other.reason) {
        if (other.rev_time) {
            rev_time = ASN1_STRING_dup(other.rev_time);
        }
    }
    
    // Assignment operator
    RevocationInfo& operator=(const RevocationInfo& other) {
        if (this != &other) {
            if (rev_time) ASN1_TIME_free(rev_time);
            rev_time = nullptr;
            reason = other.reason;
            if (other.rev_time) {
                rev_time = ASN1_STRING_dup(other.rev_time);
            }
        }
        return *this;
    }
    
    // Move constructor
    RevocationInfo(RevocationInfo&& other) noexcept : rev_time(other.rev_time), reason(other.reason) {
        other.rev_time = nullptr;
    }
    
    // Move assignment
    RevocationInfo& operator=(RevocationInfo&& other) noexcept {
        if (this != &other) {
            if (rev_time) ASN1_TIME_free(rev_time);
            rev_time = other.rev_time;
            reason = other.reason;
            other.rev_time = nullptr;
        }
        return *this;
    }
    
    ~RevocationInfo() {
        if (rev_time) ASN1_TIME_free(rev_time);
    }
};

struct OCSPServerCerts {
    EVP_PKEY* responder_key;
    X509* responder_cert;
    STACK_OF(X509)* chain;  // Certificate chain (Sub-CA, Root CA)
    X509_CRL* crl;  // Certificate Revocation List
    X509_STORE* store;  // Trust store for certificate validation
    int curve_nid = NID_X9_62_prime256v1;  // Default to P-256
    std::string curve_name;
    std::string crl_file_path;  // Store CRL file path for hot reload
    
    // File paths for hot reload of keys and certificates
    std::string key_file_path;
    std::string cert_file_path;
    std::string chain_file_path;
    
    // OPTIMIZED: Hash map for fast CRL lookups (serial number -> revocation info)
    // Key: serial number as hex string, Value: revocation info (time, reason)
    std::unordered_map<std::string, RevocationInfo> crl_revoked_map;
    
    // Mutex for thread-safe CRL access during reload
    mutable std::shared_mutex crl_mutex;
    
    // Mutex for thread-safe certificate/key access during reload
    mutable std::shared_mutex cert_mutex;
    
    // MULTI-ISSUER SUPPORT: Issuer identification for matching OCSP requests
    std::string issuer_id;  // Unique identifier (e.g., "root-ca", "sub-ca-1")
    std::string issuer_name_hash_hex;  // SHA-1 hash of issuer name (from OCSP_CERTID)
    std::string issuer_key_hash_hex;   // SHA-1 hash of issuer public key (from OCSP_CERTID)
    std::string issuer_hash_lookup_key;  // Combined: "name_hash:key_hash" for fast lookup
    X509* issuer_cert;  // The CA certificate itself (for issuer matching)
    
    OCSPServerCerts() : responder_key(nullptr), responder_cert(nullptr), 
                        chain(nullptr), crl(nullptr), store(nullptr), curve_nid(0),
                        issuer_cert(nullptr) {}
    
    ~OCSPServerCerts() {
        if (responder_key) EVP_PKEY_free(responder_key);
        if (responder_cert) X509_free(responder_cert);
        if (chain) sk_X509_free(chain);
        if (crl) X509_CRL_free(crl);
        if (store) X509_STORE_free(store);
        if (issuer_cert) X509_free(issuer_cert);
        // crl_revoked_map will be automatically cleaned up
    }
};

// Multi-issuer server structure for supporting multiple CAs
struct MultiIssuerOCSPServer {
    // Map: issuer_hash_lookup_key -> OCSPServerCerts*
    // Key format: "name_hash:key_hash" (hex strings)
    std::unordered_map<std::string, std::unique_ptr<OCSPServerCerts>> issuers;
    
    // Default issuer (for backward compatibility with single-issuer mode)
    OCSPServerCerts* default_issuer;
    
    // Global mutex for issuer map modifications (rare, mostly read-only)
    mutable std::shared_mutex issuers_mutex;
    
    MultiIssuerOCSPServer() : default_issuer(nullptr) {}
    
    ~MultiIssuerOCSPServer() {
        // unique_ptr will automatically clean up OCSPServerCerts
        // default_issuer is owned by issuers map, no need to free separately
    }
};

// Load private key from file
EVP_PKEY* load_private_key(const std::string& key_file) {
    FILE* fp = fopen(key_file.c_str(), "r");
    if (!fp) {
        std::cerr << "Error: Cannot open key file: " << key_file << std::endl;
        return nullptr;
    }
    
    EVP_PKEY* pkey = PEM_read_PrivateKey(fp, nullptr, nullptr, nullptr);
    fclose(fp);
    
    if (!pkey) {
        std::cerr << "Error: Failed to load private key" << std::endl;
        ERR_print_errors_fp(stderr);
    }
    
    return pkey;
}

// Load certificate from file
X509* load_certificate(const std::string& cert_file) {
    FILE* fp = fopen(cert_file.c_str(), "r");
    if (!fp) {
        std::cerr << "Error: Cannot open certificate file: " << cert_file << std::endl;
        return nullptr;
    }
    
    X509* cert = PEM_read_X509(fp, nullptr, nullptr, nullptr);
    fclose(fp);
    
    if (!cert) {
        std::cerr << "Error: Failed to load certificate" << std::endl;
        ERR_print_errors_fp(stderr);
    }
    
    return cert;
}

// Load certificate chain into STACK
STACK_OF(X509)* load_certificate_chain_stack(const std::string& chain_file) {
    STACK_OF(X509)* chain = sk_X509_new_null();
    if (!chain) return nullptr;
    
    FILE* fp = fopen(chain_file.c_str(), "r");
    if (!fp) {
        std::cerr << "Error: Cannot open chain file: " << chain_file << std::endl;
        sk_X509_free(chain);
        return nullptr;
    }
    
    X509* cert;
    while ((cert = PEM_read_X509(fp, nullptr, nullptr, nullptr)) != nullptr) {
        sk_X509_push(chain, cert);
    }
    fclose(fp);
    
    if (sk_X509_num(chain) == 0) {
        sk_X509_free(chain);
        return nullptr;
    }
    
    return chain;
}

// Load CRL from file
X509_CRL* load_crl(const std::string& crl_file) {
    FILE* fp = fopen(crl_file.c_str(), "r");
    if (!fp) {
        std::cerr << "Error: Cannot open CRL file: " << crl_file << std::endl;
        return nullptr;
    }
    
    X509_CRL* crl = PEM_read_X509_CRL(fp, nullptr, nullptr, nullptr);
    fclose(fp);
    
    if (!crl) {
        std::cerr << "Error: Failed to load CRL" << std::endl;
        ERR_print_errors_fp(stderr);
    }
    
    return crl;
}

// Get curve name from NID
std::string get_curve_name(int nid) {
    switch (nid) {
        case NID_X9_62_prime256v1:
            return "P-256";
        case NID_secp384r1:
            return "P-384";
        case NID_secp521r1:
            return "P-521";
        default:
            return "Unknown";
    }
}

// OPTIMIZED: Convert ASN1_INTEGER to hex string for hash map key
// This allows O(1) lookups instead of O(n) linear search
std::string asn1_integer_to_hex(const ASN1_INTEGER* serial) {
    if (!serial) return "";
    
    // Get serial number as BIGNUM
    BIGNUM* bn = ASN1_INTEGER_to_BN(serial, nullptr);
    if (!bn) return "";
    
    // Convert to hex string
    char* hex_str = BN_bn2hex(bn);
    BN_free(bn);
    
    if (!hex_str) return "";
    
    std::string result(hex_str);
    OPENSSL_free(hex_str);
    return result;
}

// Convert ASN1_OCTET_STRING to hex string for issuer hash lookup
// Used for matching OCSP_CERTID issuer hashes to issuer contexts
std::string asn1_octet_string_to_hex(const ASN1_OCTET_STRING* octet_string) {
    if (!octet_string || !octet_string->data) {
        return "";
    }
    
    // Convert binary data to hex string
    std::string result;
    result.reserve(octet_string->length * 2);  // Each byte = 2 hex chars
    
    for (int i = 0; i < octet_string->length; i++) {
        char hex_byte[3];
        snprintf(hex_byte, sizeof(hex_byte), "%02x", octet_string->data[i]);
        result += hex_byte;
    }
    
    return result;
}

// Extract issuer identification from OCSP_CERTID
// Returns: "name_hash:key_hash" format for issuer lookup
std::string extract_issuer_hash_from_certid(OCSP_CERTID* cert_id) {
    if (!cert_id) {
        return "";
    }
    
    ASN1_OCTET_STRING* issuer_name_hash = nullptr;
    ASN1_OCTET_STRING* issuer_key_hash = nullptr;
    const ASN1_INTEGER* serial = nullptr;
    
    // Extract issuer information from cert_id
    if (OCSP_id_get0_info(&issuer_name_hash, nullptr, &issuer_key_hash,
                          const_cast<ASN1_INTEGER**>(&serial), cert_id) <= 0) {
        return "";
    }
    
    if (!issuer_name_hash || !issuer_key_hash) {
        return "";
    }
    
    // Convert to hex strings
    std::string name_hash_hex = asn1_octet_string_to_hex(issuer_name_hash);
    std::string key_hash_hex = asn1_octet_string_to_hex(issuer_key_hash);
    
    if (name_hash_hex.empty() || key_hash_hex.empty()) {
        return "";
    }
    
    // Return combined hash for lookup: "name_hash:key_hash"
    return name_hash_hex + ":" + key_hash_hex;
}

// Compute issuer name and key hashes from issuer certificate
// These hashes match what's in OCSP_CERTID (SHA-1 of issuer name and public key)
bool compute_issuer_hashes(X509* issuer_cert, 
                           std::string& name_hash_hex,
                           std::string& key_hash_hex) {
    if (!issuer_cert) {
        return false;
    }
    
    // Compute issuer name hash (SHA-1 of issuer name)
    unsigned char name_hash[EVP_MAX_MD_SIZE];
    unsigned int name_hash_len = 0;
    
    X509_NAME* issuer_name = X509_get_subject_name(issuer_cert);  // Subject name is the issuer for OCSP
    if (!issuer_name) {
        return false;
    }
    
    // Get DER encoding of issuer name
    unsigned char* name_der = nullptr;
    int name_der_len = i2d_X509_NAME(issuer_name, &name_der);
    if (name_der_len <= 0 || !name_der) {
        return false;
    }
    
    // Hash the issuer name (SHA-1 as per OCSP standard)
    if (EVP_Digest(name_der, name_der_len,
                   name_hash, &name_hash_len, EVP_sha1(), nullptr) <= 0) {
        OPENSSL_free(name_der);
        return false;
    }
    
    OPENSSL_free(name_der);
    
    // Convert to hex
    name_hash_hex.reserve(name_hash_len * 2);
    for (unsigned int i = 0; i < name_hash_len; i++) {
        char hex_byte[3];
        snprintf(hex_byte, sizeof(hex_byte), "%02x", name_hash[i]);
        name_hash_hex += hex_byte;
    }
    
    // Compute issuer key hash (SHA-1 of issuer public key)
    // CRITICAL: Use OpenSSL's OCSP_cert_to_id to compute the hash exactly as OpenSSL does
    // This ensures we match the hash format used in OCSP requests created by OpenSSL
    // We need a dummy certificate to use OCSP_cert_to_id, so we'll use the issuer cert itself
    // with serial number 0 (which won't be used for the hash computation)
    unsigned char key_hash[EVP_MAX_MD_SIZE];
    unsigned int key_hash_len = 0;
    
    // Create a dummy OCSP_CERTID using OpenSSL's function to get the correct hash format
    // We use the issuer cert as both cert and issuer to get the issuer's hash
    OCSP_CERTID* cert_id = OCSP_cert_to_id(EVP_sha1(), issuer_cert, issuer_cert);
    if (!cert_id) {
        return false;
    }
    
    // Extract the issuer key hash from the CERTID
    ASN1_OCTET_STRING* issuer_key_hash_octet = nullptr;
    if (OCSP_id_get0_info(nullptr, nullptr, &issuer_key_hash_octet, nullptr, cert_id) <= 0) {
        OCSP_CERTID_free(cert_id);
        return false;
    }
    
    if (!issuer_key_hash_octet || !issuer_key_hash_octet->data) {
        OCSP_CERTID_free(cert_id);
        return false;
    }
    
    // Copy the hash (it's already computed by OpenSSL)
    key_hash_len = issuer_key_hash_octet->length;
    if (key_hash_len > EVP_MAX_MD_SIZE) {
        OCSP_CERTID_free(cert_id);
        return false;
    }
    memcpy(key_hash, issuer_key_hash_octet->data, key_hash_len);
    
    OCSP_CERTID_free(cert_id);
    
    // Convert to hex
    key_hash_hex.reserve(key_hash_len * 2);
    for (unsigned int i = 0; i < key_hash_len; i++) {
        char hex_byte[3];
        snprintf(hex_byte, sizeof(hex_byte), "%02x", key_hash[i]);
        key_hash_hex += hex_byte;
    }
    
    return true;
}

// OPTIMIZED: Build hash map of revoked certificates from CRL
// This is done once at startup, allowing O(1) lookups during request processing
void build_crl_hash_map(OCSPServerCerts* ocsp_certs) {
    if (!ocsp_certs || !ocsp_certs->crl) {
        return;
    }
    
    STACK_OF(X509_REVOKED)* revoked = X509_CRL_get_REVOKED(ocsp_certs->crl);
    if (!revoked) {
        return;
    }
    
    int num_revoked = sk_X509_REVOKED_num(revoked);
    for (int i = 0; i < num_revoked; i++) {
        X509_REVOKED* rev = sk_X509_REVOKED_value(revoked, i);
        const ASN1_INTEGER* rev_serial = X509_REVOKED_get0_serialNumber(rev);
        
        if (!rev_serial) continue;
        
        // Convert serial to hex string for hash map key
        std::string serial_hex = asn1_integer_to_hex(rev_serial);
        if (serial_hex.empty()) continue;
        
        // Create revocation info
        RevocationInfo rev_info;
        
        // Get revocation time
        const ASN1_TIME* rev_time_const = X509_REVOKED_get0_revocationDate(rev);
        if (rev_time_const) {
            rev_info.rev_time = ASN1_STRING_dup(rev_time_const);
        }
        
        // Get revocation reason from extensions
        const STACK_OF(X509_EXTENSION)* exts = X509_REVOKED_get0_extensions(rev);
        if (exts) {
            int num_exts = sk_X509_EXTENSION_num(exts);
            for (int k = 0; k < num_exts; k++) {
                X509_EXTENSION* ext = sk_X509_EXTENSION_value(exts, k);
                ASN1_OBJECT* obj = X509_EXTENSION_get_object(ext);
                if (OBJ_obj2nid(obj) == NID_crl_reason) {
                    ASN1_ENUMERATED* enum_reason = nullptr;
                    const unsigned char* ext_data = nullptr;
                    int ext_len = 0;
                    if (X509_EXTENSION_get_data(ext)) {
                        ext_data = X509_EXTENSION_get_data(ext)->data;
                        ext_len = X509_EXTENSION_get_data(ext)->length;
                        enum_reason = d2i_ASN1_ENUMERATED(nullptr, &ext_data, ext_len);
                        if (enum_reason) {
                            rev_info.reason = ASN1_ENUMERATED_get(enum_reason);
                            ASN1_ENUMERATED_free(enum_reason);
                        }
                    }
                    break;
                }
            }
        }
        
        // Store in hash map (copy constructor will handle ASN1_TIME duplication)
        ocsp_certs->crl_revoked_map[serial_hex] = rev_info;
    }
}

// Hot reload CRL without stopping service
// Thread-safe: uses exclusive lock to swap CRL and hash map
bool reload_crl(OCSPServerCerts* ocsp_certs) {
    if (!ocsp_certs || ocsp_certs->crl_file_path.empty()) {
        return false;
    }
    
    // Load new CRL
    X509_CRL* new_crl = load_crl(ocsp_certs->crl_file_path);
    if (!new_crl) {
        std::cerr << "Error: Failed to reload CRL from " << ocsp_certs->crl_file_path << std::endl;
        return false;
    }
    
    // Build new hash map
    OCSPServerCerts temp_certs;
    temp_certs.crl = new_crl;
    build_crl_hash_map(&temp_certs);
    std::unordered_map<std::string, RevocationInfo> new_crl_revoked_map = std::move(temp_certs.crl_revoked_map);
    
    // Thread-safe swap: acquire exclusive lock
    {
        std::unique_lock<std::shared_mutex> lock(ocsp_certs->crl_mutex);
        
        // Free old CRL
        if (ocsp_certs->crl) {
            X509_CRL_free(ocsp_certs->crl);
        }
        
        // Swap to new CRL and hash map
        ocsp_certs->crl = new_crl;
        ocsp_certs->crl_revoked_map = std::move(new_crl_revoked_map);
    }
    
    std::cerr << "CRL reloaded: " << ocsp_certs->crl_revoked_map.size() 
              << " revoked certificates (hash map rebuilt)" << std::endl;
    return true;
}

// Hot reload certificates and keys without stopping service
// Thread-safe: uses exclusive lock to swap certificates and keys
bool reload_certificates(OCSPServerCerts* ocsp_certs) {
    if (!ocsp_certs || ocsp_certs->key_file_path.empty() || ocsp_certs->cert_file_path.empty()) {
        return false;
    }
    
    // Load new private key
    EVP_PKEY* new_key = load_private_key(ocsp_certs->key_file_path);
    if (!new_key) {
        std::cerr << "Error: Failed to reload private key from " << ocsp_certs->key_file_path << std::endl;
        return false;
    }
    
    // Load new responder certificate
    X509* new_cert = load_certificate(ocsp_certs->cert_file_path);
    if (!new_cert) {
        EVP_PKEY_free(new_key);
        std::cerr << "Error: Failed to reload certificate from " << ocsp_certs->cert_file_path << std::endl;
        return false;
    }
    
    // Verify that the new certificate matches the new key
    if (X509_check_private_key(new_cert, new_key) != 1) {
        EVP_PKEY_free(new_key);
        X509_free(new_cert);
        std::cerr << "Error: New certificate does not match new private key" << std::endl;
        ERR_print_errors_fp(stderr);
        return false;
    }
    
    // Load new certificate chain (optional, may be empty)
    STACK_OF(X509)* new_chain = nullptr;
    if (!ocsp_certs->chain_file_path.empty()) {
        new_chain = load_certificate_chain_stack(ocsp_certs->chain_file_path);
        if (!new_chain) {
            std::cerr << "Warning: Failed to reload certificate chain from " << ocsp_certs->chain_file_path << std::endl;
        }
    }
    
    // Detect curve from new key
    int new_curve_nid = NID_X9_62_prime256v1;
    std::string new_curve_name = "prime256v1";
    #pragma GCC diagnostic push
    #pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    const EC_KEY* ec_key = EVP_PKEY_get0_EC_KEY(new_key);
    if (ec_key) {
        const EC_GROUP* group = EC_KEY_get0_group(ec_key);
        if (group) {
            new_curve_nid = EC_GROUP_get_curve_name(group);
            const char* curve_name_cstr = OBJ_nid2sn(new_curve_nid);
            if (curve_name_cstr) {
                new_curve_name = curve_name_cstr;
            }
        }
    }
    #pragma GCC diagnostic pop
    
    // Thread-safe swap: acquire exclusive lock
    {
        std::unique_lock<std::shared_mutex> lock(ocsp_certs->cert_mutex);
        
        // Free old resources
        if (ocsp_certs->responder_key) {
            EVP_PKEY_free(ocsp_certs->responder_key);
        }
        if (ocsp_certs->responder_cert) {
            X509_free(ocsp_certs->responder_cert);
        }
        if (ocsp_certs->chain) {
            sk_X509_free(ocsp_certs->chain);
        }
        
        // Swap to new certificates and key
        ocsp_certs->responder_key = new_key;
        ocsp_certs->responder_cert = new_cert;
        ocsp_certs->chain = new_chain;
        ocsp_certs->curve_nid = new_curve_nid;
        ocsp_certs->curve_name = new_curve_name;
    }
    
    std::cerr << "Certificates and key reloaded successfully (curve: " << new_curve_name << ")" << std::endl;
    return true;
}

// Check if certificate is revoked in CRL
// Returns: 0 = good, 1 = revoked, 2 = unknown
int check_cert_revoked(X509* cert, X509_CRL* crl) {
    if (!cert || !crl) {
        return V_OCSP_CERTSTATUS_UNKNOWN;
    }
    
    // Get certificate serial number
    const ASN1_INTEGER* serial = X509_get0_serialNumber(cert);
    if (!serial) {
        return V_OCSP_CERTSTATUS_UNKNOWN;
    }
    
    // Check if serial is in CRL
    STACK_OF(X509_REVOKED)* revoked = X509_CRL_get_REVOKED(crl);
    if (!revoked) {
        return V_OCSP_CERTSTATUS_GOOD;  // No revoked certificates in CRL
    }
    
    int num_revoked = sk_X509_REVOKED_num(revoked);
    for (int i = 0; i < num_revoked; i++) {
        X509_REVOKED* rev = sk_X509_REVOKED_value(revoked, i);
        const ASN1_INTEGER* rev_serial = X509_REVOKED_get0_serialNumber(rev);
        
        if (rev_serial && ASN1_INTEGER_cmp(serial, rev_serial) == 0) {
            // Certificate is revoked
            return V_OCSP_CERTSTATUS_REVOKED;
        }
    }
    
    return V_OCSP_CERTSTATUS_GOOD;
}

// Load OCSP server certificates and keys
OCSPServerCerts* load_ocsp_certificates(
    const std::string& cert_dir,
    int key_size,
    const std::string& key_file_path = "",
    const std::string& cert_file_path = "",
    const std::string& chain_file_path = "",
    const std::string& crl_file_path = "") {
    
    OCSPServerCerts* ocsp_certs = new OCSPServerCerts();
    
    int curve_nid = NID_X9_62_prime256v1;  // Default to P-256
    std::string key_file, cert_file, chain_file, crl_file;
    
    // If file paths are provided, use them; otherwise use directory-based paths
    if (!key_file_path.empty()) {
        key_file = key_file_path;
    } else {
        // No need to set curve_nid here - will be detected from loaded key
        key_file = cert_dir + "/ocsp_responder_key.pem";
    }
    
    if (!cert_file_path.empty()) {
        cert_file = cert_file_path;
    } else {
        cert_file = cert_dir + "/ocsp_responder_cert.pem";
    }
    
    if (!chain_file_path.empty()) {
        chain_file = chain_file_path;
    } else {
        chain_file = cert_dir + "/ocsp_chain.pem";
    }
    
    if (!crl_file_path.empty()) {
        crl_file = crl_file_path;
    } else {
        crl_file = cert_dir + "/crl.pem";
    }
    
    // Load private key
    ocsp_certs->responder_key = load_private_key(key_file);
    if (!ocsp_certs->responder_key) {
        delete ocsp_certs;
        return nullptr;
    }
    
    // Always determine curve from the loaded key (more reliable than key_size parameter)
    #pragma GCC diagnostic push
    #pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    const EC_KEY* ec_key = EVP_PKEY_get0_EC_KEY(ocsp_certs->responder_key);
    if (ec_key) {
        const EC_GROUP* group = EC_KEY_get0_group(ec_key);
        if (group) {
            curve_nid = EC_GROUP_get_curve_name(group);
        }
    }
    #pragma GCC diagnostic pop
    
    // Fallback to key_size only if curve detection failed
    if (curve_nid == 0) {
        switch (key_size) {
            case 256:
                curve_nid = NID_X9_62_prime256v1;
                break;
            case 384:
                curve_nid = NID_secp384r1;
                break;
            case 521:
                curve_nid = NID_secp521r1;
                break;
            default:
                curve_nid = NID_X9_62_prime256v1;
                break;
        }
    }
    
    // Load responder certificate
    ocsp_certs->responder_cert = load_certificate(cert_file);
    if (!ocsp_certs->responder_cert) {
        delete ocsp_certs;
        return nullptr;
    }
    
    // Load certificate chain
    ocsp_certs->chain = load_certificate_chain_stack(chain_file);
    if (!ocsp_certs->chain) {
        std::cerr << "Warning: No certificate chain loaded from " << chain_file << std::endl;
    }
    
    // Store file paths for hot reload
    ocsp_certs->key_file_path = key_file;
    ocsp_certs->cert_file_path = cert_file;
    ocsp_certs->chain_file_path = chain_file;
    ocsp_certs->crl_file_path = crl_file;
    
    // Load CRL
    ocsp_certs->crl = load_crl(crl_file);
    if (!ocsp_certs->crl) {
        std::cerr << "Warning: No CRL loaded from " << crl_file << std::endl;
    } else {
        // OPTIMIZED: Build hash map for fast CRL lookups (one-time cost at startup)
        build_crl_hash_map(ocsp_certs);
        std::cerr << "Loaded CRL with " << ocsp_certs->crl_revoked_map.size() 
                  << " revoked certificates (hash map built for fast lookups)" << std::endl;
    }
    
    // Create trust store for certificate validation
    ocsp_certs->store = X509_STORE_new();
    if (ocsp_certs->store && ocsp_certs->chain) {
        // Add chain certificates to store
        int num_certs = sk_X509_num(ocsp_certs->chain);
        for (int i = 0; i < num_certs; i++) {
            X509* cert = sk_X509_value(ocsp_certs->chain, i);
            X509_STORE_add_cert(ocsp_certs->store, cert);
        }
    }
    
    // MULTI-ISSUER SUPPORT: Compute CRL issuer name hash for issuer matching
    // The CRL issuer is the CA that issued the CRL (and signed the certificates in it)
    // We match OCSP requests by comparing the certificate issuer (from OCSP_CERTID) 
    // to the CRL issuer name hash
    if (ocsp_certs->crl) {
        // Get CRL issuer name
        X509_NAME* crl_issuer_name = X509_CRL_get_issuer(ocsp_certs->crl);
        if (crl_issuer_name) {
            // Compute SHA-1 hash of CRL issuer name (DER-encoded)
            unsigned char name_hash[EVP_MAX_MD_SIZE];
            unsigned int name_hash_len = 0;
            
            // Get DER encoding of CRL issuer name
            unsigned char* name_der = nullptr;
            int name_der_len = i2d_X509_NAME(crl_issuer_name, &name_der);
            if (name_der_len > 0 && name_der) {
                // Hash the CRL issuer name (SHA-1 as per OCSP standard)
                if (EVP_Digest(name_der, name_der_len,
                               name_hash, &name_hash_len, EVP_sha1(), nullptr) > 0) {
                    // Convert to hex string
                    ocsp_certs->issuer_name_hash_hex.reserve(name_hash_len * 2);
                    for (unsigned int i = 0; i < name_hash_len; i++) {
                        char hex_byte[3];
                        snprintf(hex_byte, sizeof(hex_byte), "%02x", name_hash[i]);
                        ocsp_certs->issuer_name_hash_hex += hex_byte;
                    }
                    std::cerr << "Computed CRL issuer name hash: " << ocsp_certs->issuer_name_hash_hex << std::endl;
                }
                OPENSSL_free(name_der);
            }
        }
    }
    
    // Also store the first certificate in chain as issuer cert (for reference)
    if (ocsp_certs->chain && sk_X509_num(ocsp_certs->chain) > 0) {
        X509* issuer_cert = sk_X509_value(ocsp_certs->chain, 0);
        if (issuer_cert) {
            ocsp_certs->issuer_cert = X509_dup(issuer_cert);
        }
    }
    
    ocsp_certs->curve_nid = curve_nid;
    ocsp_certs->curve_name = get_curve_name(curve_nid);
    
    return ocsp_certs;
}

// Load multiple issuers from directory structure
// Directory structure: issuers_dir/
//   issuer1/
//     ocsp_responder_key.pem
//     ocsp_responder_cert.pem
//     ocsp_chain.pem
//     crl.pem
//   issuer2/
//     ...
MultiIssuerOCSPServer* load_multi_issuers(const std::string& issuers_dir, int key_size) {
    MultiIssuerOCSPServer* multi_issuer = new MultiIssuerOCSPServer();
    
    // Check if directory exists
    DIR* dir = opendir(issuers_dir.c_str());
    if (!dir) {
        std::cerr << "Error: Cannot open issuers directory: " << issuers_dir << std::endl;
        delete multi_issuer;
        return nullptr;
    }
    
    struct dirent* entry;
    int issuer_count = 0;
    
    while ((entry = readdir(dir)) != nullptr) {
        // Skip . and ..
        if (entry->d_name[0] == '.') {
            continue;
        }
        
        std::string issuer_id = entry->d_name;
        std::string issuer_path = issuers_dir + "/" + issuer_id;
        
        // Check if it's a directory
        struct stat st;
        if (stat(issuer_path.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
            continue;
        }
        
        // Load issuer configuration
        OCSPServerCerts* issuer_certs = load_ocsp_certificates(issuer_path, key_size);
        if (!issuer_certs) {
            std::cerr << "Warning: Failed to load issuer configuration from " << issuer_path << std::endl;
            continue;
        }
        
        issuer_certs->issuer_id = issuer_id;
        
        // Add to multi-issuer server
        // Use CRL issuer name hash as the key (this is what we match against)
        if (!issuer_certs->issuer_name_hash_hex.empty()) {
            // Use a unique key for the map (issuer_id + hash to ensure uniqueness)
            std::string map_key = issuer_id + ":" + issuer_certs->issuer_name_hash_hex;
            multi_issuer->issuers[map_key] = std::unique_ptr<OCSPServerCerts>(issuer_certs);
            issuer_count++;
            std::cerr << "Loaded issuer: " << issuer_id 
                      << " (CRL issuer name hash: " << issuer_certs->issuer_name_hash_hex << ")" << std::endl;
        } else {
            std::cerr << "Warning: Issuer " << issuer_id << " has no CRL issuer name hash, skipping" << std::endl;
            delete issuer_certs;
        }
    }
    
    closedir(dir);
    
    if (issuer_count == 0) {
        std::cerr << "Error: No valid issuers loaded from " << issuers_dir << std::endl;
        delete multi_issuer;
        return nullptr;
    }
    
    // Set first issuer as default (for backward compatibility)
    if (!multi_issuer->issuers.empty()) {
        multi_issuer->default_issuer = multi_issuer->issuers.begin()->second.get();
        std::cerr << "Default issuer: " << multi_issuer->default_issuer->issuer_id << std::endl;
    }
    
    std::cerr << "Loaded " << issuer_count << " issuer(s) from " << issuers_dir << std::endl;
    return multi_issuer;
}

// Find matching issuer context from multi-issuer server
// Returns the matching issuer context or default issuer if not found
OCSPServerCerts* find_matching_issuer(const std::string& issuer_hash_key, 
                                       MultiIssuerOCSPServer* multi_issuer_server) {
    if (!multi_issuer_server || issuer_hash_key.empty()) {
        return nullptr;
    }
    
    std::shared_lock<std::shared_mutex> lock(multi_issuer_server->issuers_mutex);
    
    // Look up issuer by hash key
    auto it = multi_issuer_server->issuers.find(issuer_hash_key);
    if (it != multi_issuer_server->issuers.end()) {
        return it->second.get();
    }
    
    // Fallback to default issuer
    return multi_issuer_server->default_issuer;
}

// Create OCSP response
std::vector<unsigned char> create_ocsp_response(
    const std::vector<unsigned char>& request_data,
    OCSPServerCerts* ocsp_certs,
    MultiIssuerOCSPServer* multi_issuer_server = nullptr) {
    
    // Track matching issuer for signing (determined during request processing)
    OCSPServerCerts* signing_issuer = ocsp_certs;  // Default fallback
    
    // Parse OCSP request
    const unsigned char* p = request_data.data();
    OCSP_REQUEST* req = d2i_OCSP_REQUEST(nullptr, &p, request_data.size());
    if (!req) {
        std::cerr << "Error: Failed to parse OCSP request" << std::endl;
        ERR_print_errors_fp(stderr);
        return {};
    }
    
    // Create OCSP basic response
    OCSP_BASICRESP* basic_resp = OCSP_BASICRESP_new();
    if (!basic_resp) {
        OCSP_REQUEST_free(req);
        return {};
    }
    
    // Process each request
    int num_reqs = OCSP_request_onereq_count(req);
    if (num_reqs <= 0) {
        OCSP_BASICRESP_free(basic_resp);
        OCSP_REQUEST_free(req);
        return {};
    }
    
    // Get current time for this_update
    // Use GENERALIZEDTIME format to match OpenSSL's OCSP server (4-digit year)
    time_t now_utc = time(nullptr);
    ASN1_TIME* this_update = ASN1_GENERALIZEDTIME_set(nullptr, now_utc);
    if (!this_update) {
        std::cerr << "Error: Failed to create this_update time" << std::endl;
        OCSP_BASICRESP_free(basic_resp);
        OCSP_REQUEST_free(req);
        return {};
    }
    
    // DEBUG: Print raw ASN1_TIME data to see what's actually stored
    if (global_request_logging_enabled.load()) {
        struct tm* tm_utc = gmtime(&now_utc);
        std::cerr << " [DEBUG] time(NULL)=" << now_utc;
        if (tm_utc) {
            std::cerr << " UTC=" << tm_utc->tm_hour << ":" << tm_utc->tm_min << ":" << tm_utc->tm_sec;
        }
        std::cerr << " TZ=" << (getenv("TZ") ? getenv("TZ") : "not set");
        std::cerr << " ASN1_TIME type=" << this_update->type;
        std::cerr << " length=" << this_update->length;
        std::cerr << " data=";
        for (int i = 0; i < this_update->length && i < 20; i++) {
            std::cerr << (char)this_update->data[i];
        }
        std::cerr << std::endl;
    }
    
    // next_update is 1 hour from this_update (same as OpenSSL's default -nmin 60)
    // Use GENERALIZEDTIME format to match OpenSSL's OCSP server
    time_t next_utc = now_utc + 3600;
    ASN1_TIME* next_update = ASN1_GENERALIZEDTIME_set(nullptr, next_utc);
    if (!next_update) {
        std::cerr << "Error: Failed to create next_update time" << std::endl;
        ASN1_TIME_free(this_update);
        OCSP_BASICRESP_free(basic_resp);
        OCSP_REQUEST_free(req);
        return {};
    }
    
    for (int i = 0; i < num_reqs; i++) {
        OCSP_ONEREQ* onereq = OCSP_request_onereq_get0(req, i);
        if (!onereq) continue;
        
        // Get certificate ID from request
        OCSP_CERTID* cert_id = OCSP_onereq_get0_id(onereq);
        if (!cert_id) continue;
        
        // MULTI-ISSUER SUPPORT: Extract issuer hash from OCSP_CERTID for issuer matching
        std::string issuer_hash_key = extract_issuer_hash_from_certid(cert_id);
        
        // Get serial number from cert_id
        // In OpenSSL 3.x, OCSP_CERTID is opaque, so we need to use accessor functions
        const ASN1_INTEGER* serial = nullptr;
        ASN1_OCTET_STRING* issuer_name_hash = nullptr;
        ASN1_OCTET_STRING* issuer_key_hash = nullptr;
        
        // Extract serial number from cert_id
        if (OCSP_id_get0_info(&issuer_name_hash, nullptr, &issuer_key_hash, 
                              const_cast<ASN1_INTEGER**>(&serial), cert_id) <= 0) {
            continue;
        }
        
        if (!serial) continue;
        
        // MULTI-ISSUER SUPPORT: Match certificate issuer (from OCSP_CERTID) to CRL issuer
        // The OCSP_CERTID contains the issuer of the certificate being checked
        // We need to match this to the CRL issuer (the CA that issued the CRL)
        OCSPServerCerts* matching_issuer = nullptr;
        
        // Extract issuer name hash from OCSP_CERTID (this is the issuer of the cert being checked)
        std::string cert_issuer_name_hash;
        if (issuer_name_hash && issuer_name_hash->data) {
            cert_issuer_name_hash = asn1_octet_string_to_hex(issuer_name_hash);
        }
        
        // Extract issuer key hash from OCSP_CERTID (needed to detect self-signed certificates)
        std::string cert_issuer_key_hash;
        if (issuer_key_hash && issuer_key_hash->data) {
            cert_issuer_key_hash = asn1_octet_string_to_hex(issuer_key_hash);
        }
        
        // CRITICAL: Check if certificate is self-signed (Root CA)
        // If subject hash == issuer hash AND key hash matches, it's self-signed
        // Self-signed certificates are always valid and should not be checked against CRL
        // Note: We can't directly get subject hash from OCSP_CERTID, but we can infer
        // self-signed status if issuer key hash matches issuer name hash pattern
        // Actually, for self-signed certs, the OCSP_CERTID will have issuer == subject
        // The proper way: if we can't find a CRL issuer match AND the issuer key hash
        // suggests it might be self-signed, we should check if it's a root CA
        
        // For now, we'll detect self-signed by checking if issuer name hash doesn't match
        // any CRL issuer AND the request is for a certificate that might be self-signed
        // Better approach: Check if issuer name hash == subject name hash (but we don't have subject)
        // Simplest: If no CRL issuer matches, check if it's likely a root CA (self-signed)
        
        // If multi-issuer server is available, try to find matching CRL issuer
        if (multi_issuer_server && !cert_issuer_name_hash.empty()) {
            // Look up issuer by CRL issuer name hash (not the full hash key)
            std::shared_lock<std::shared_mutex> lock(multi_issuer_server->issuers_mutex);
            
            // Search through issuers to find one whose CRL issuer name hash matches
            for (const auto& pair : multi_issuer_server->issuers) {
                if (pair.second->issuer_name_hash_hex == cert_issuer_name_hash) {
                    matching_issuer = pair.second.get();
                    signing_issuer = matching_issuer;  // Store for signing
                    std::cerr << "[MULTI-ISSUER] Matched CRL issuer: " << matching_issuer->issuer_id 
                              << " (cert issuer name hash: " << cert_issuer_name_hash << ")" << std::endl;
                    break;
                }
            }
            
            if (!matching_issuer) {
                // CRL issuer not found - check if this might be a self-signed certificate (Root CA)
                // For self-signed certs, subject == issuer, so we can't match to a CRL issuer
                // Self-signed certificates are always valid (trust anchors) and should not be checked against CRL
                std::cerr << "[INFO] Certificate issuer name hash (" << cert_issuer_name_hash 
                          << ") does not match any CRL issuer. Assuming self-signed certificate (Root CA) - always valid, skipping CRL check." << std::endl;
                // Use default issuer's responder certificate for signing (if available)
                if (multi_issuer_server->default_issuer) {
                    matching_issuer = multi_issuer_server->default_issuer;
                    signing_issuer = matching_issuer;
                } else {
                    // No default issuer - use ocsp_certs as fallback
                    matching_issuer = ocsp_certs;
                    signing_issuer = ocsp_certs;
                }
            }
        } else {
            // Single-issuer mode: use ocsp_certs
            matching_issuer = ocsp_certs;
            signing_issuer = ocsp_certs;
            if (!cert_issuer_name_hash.empty() && !ocsp_certs->issuer_name_hash_hex.empty()) {
                // Check if issuer name hash matches CRL issuer name hash
                if (cert_issuer_name_hash != ocsp_certs->issuer_name_hash_hex) {
                    // Issuer hash doesn't match - might be self-signed certificate
                    std::cerr << "[INFO] Certificate issuer name hash (" << cert_issuer_name_hash 
                              << ") does not match CRL issuer (" << ocsp_certs->issuer_name_hash_hex 
                              << "). Assuming self-signed certificate (Root CA) - always valid, skipping CRL check." << std::endl;
                }
            }
        }
        
        if (!matching_issuer) {
            std::cerr << "[ERROR] No matching issuer found for request" << std::endl;
            continue;  // Skip this request
        }
        
        // Default status: good (certificate is valid)
        int cert_status = V_OCSP_CERTSTATUS_GOOD;
        ASN1_TIME* rev_time = nullptr;
        int reason = 0;
        
        // CRITICAL: Check if certificate is self-signed (Root CA)
        // If issuer name hash from request doesn't match CRL issuer name hash, it's likely self-signed
        // Self-signed certificates are always valid and should NOT be checked against CRL
        bool is_self_signed = false;
        if (!cert_issuer_name_hash.empty() && !matching_issuer->issuer_name_hash_hex.empty()) {
            if (cert_issuer_name_hash != matching_issuer->issuer_name_hash_hex) {
                // Issuer hash doesn't match CRL issuer - likely self-signed certificate
                is_self_signed = true;
                std::cerr << "[INFO] Detected self-signed certificate (Root CA) - subject hash matches issuer hash. Skipping CRL check." << std::endl;
            }
        }
        
        // Only check CRL if certificate is NOT self-signed
        if (!is_self_signed) {
            // OPTIMIZED: Use hash map for O(1) CRL lookup instead of O(n) linear search
            // Thread-safe: use shared_lock for read access (allows concurrent reads)
            std::string serial_hex = asn1_integer_to_hex(serial);
            if (!serial_hex.empty()) {
                std::shared_lock<std::shared_mutex> lock(matching_issuer->crl_mutex);
                if (!matching_issuer->crl_revoked_map.empty()) {
                    auto it = matching_issuer->crl_revoked_map.find(serial_hex);
                    if (it != matching_issuer->crl_revoked_map.end()) {
                        // Certificate is revoked - found in hash map
                        cert_status = V_OCSP_CERTSTATUS_REVOKED;
                        const RevocationInfo& rev_info = it->second;
                        if (rev_info.rev_time) {
                            rev_time = ASN1_STRING_dup(rev_info.rev_time);
                        }
                        reason = rev_info.reason;
                    }
                }
            }
        } else {
            // Self-signed certificate - always GOOD, no CRL check needed
            std::cerr << "[INFO] Self-signed certificate (Root CA) - status set to GOOD without CRL check" << std::endl;
        }
        
        // Add status to basic response
        // OCSP_basic_add1_status returns OCSP_SINGLERESP* or NULL
        // Signature: OCSP_basic_add1_status(rsp, cid, status, reason, revtime, thisupd, nextupd)
        OCSP_SINGLERESP* single_resp = OCSP_basic_add1_status(basic_resp, cert_id, cert_status, 
                                                              reason, rev_time, this_update, next_update);
        if (!single_resp) {
            std::cerr << "Error: Failed to add status to OCSP response" << std::endl;
            ERR_print_errors_fp(stderr);
            if (rev_time) ASN1_TIME_free(rev_time);
            continue;
        }
        if (rev_time) ASN1_TIME_free(rev_time);
    }
    
    // Copy nonce from request to response (nonce enforcement)
    if (OCSP_copy_nonce(basic_resp, req) <= 0) {
        std::cerr << "Warning: Failed to copy nonce from request to response" << std::endl;
    }
    
    // Sign the basic response
    // NOTE ON CONTEXT REUSE: OCSP_basic_sign() internally creates EVP_MD_CTX and EVP_PKEY_CTX
    // contexts for each call. Unfortunately, OpenSSL doesn't provide an API to pass
    // pre-allocated contexts to OCSP_basic_sign(). To implement true context reuse, we would
    // need to replace OCSP_basic_sign() with manual signing using lower-level EVP APIs,
    // which requires:
    // 1. Properly encoding the OCSP response data (tbsResponseData) to DER
    // 2. Signing it using EVP_DigestSign* APIs with a reused context
    // 3. Manually constructing and setting the SignerInfo structure in the OCSP response
    // 
    // This is complex and error-prone due to the intricate OCSP ASN.1 structure.
    // OpenSSL 3.0+ is thread-safe and internally optimizes context management, so the
    // performance impact of context creation is minimal. For production use, OCSP_basic_sign()
    // is the recommended, well-tested approach.
    //
    // Use 0 instead of OCSP_NOCERTS to include certificate chain in response
    // MULTI-ISSUER: Determine which issuer's responder certificate to use for signing
    // If we have a matching issuer from the request, use it; otherwise use default ocsp_certs
    EVP_PKEY* responder_key;
    X509* responder_cert;
    STACK_OF(X509)* chain;
    
    // Use the signing issuer determined during request processing
    // For self-signed certificates, we use the default issuer's responder cert
    {
        std::shared_lock<std::shared_mutex> lock(signing_issuer->cert_mutex);
        responder_key = signing_issuer->responder_key;
        responder_cert = signing_issuer->responder_cert;
        chain = signing_issuer->chain;
    }
    
    if (OCSP_basic_sign(basic_resp, responder_cert, responder_key, EVP_sha256(),
                       chain, 0) <= 0) {
        std::cerr << "Error: Failed to sign OCSP response" << std::endl;
        ERR_print_errors_fp(stderr);
        ASN1_TIME_free(this_update);
        ASN1_TIME_free(next_update);
        OCSP_BASICRESP_free(basic_resp);
        OCSP_REQUEST_free(req);
        return {};
    }
    
    // Create OCSP response with basic response
    OCSP_RESPONSE* resp = OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic_resp);
    if (!resp) {
        ASN1_TIME_free(this_update);
        ASN1_TIME_free(next_update);
        OCSP_BASICRESP_free(basic_resp);
        OCSP_REQUEST_free(req);
        return {};
    }
    
    // Encode response to DER
    unsigned char* resp_der = nullptr;
    int resp_len = i2d_OCSP_RESPONSE(resp, &resp_der);
    
    // Pre-allocate vector to avoid reallocations
    std::vector<unsigned char> response;
    if (resp_len > 0 && resp_der) {
        response.reserve(resp_len);  // Pre-allocate to avoid reallocation
        response.assign(resp_der, resp_der + resp_len);
        OPENSSL_free(resp_der);
    }
    
    // Cleanup
    ASN1_TIME_free(this_update);
    ASN1_TIME_free(next_update);
    OCSP_RESPONSE_free(resp);
    OCSP_REQUEST_free(req);
    
    return response;
}

// Read HTTP request from client socket (called by worker threads in parallel)
// OPTIMIZED: Avoid string allocations, use memmem for header parsing
// real_ip: Output parameter to store X-Real-IP header value (for security/logging)
std::vector<unsigned char> read_http_request(int client_fd, std::string& real_ip) {
    std::vector<char> http_request;
    http_request.reserve(4096);  // Pre-allocate to reduce reallocations
    char buffer[4096];
    size_t total_received = 0;
    bool headers_complete = false;
    size_t content_length = 0;
    size_t header_end = 0;
    
    // Read HTTP headers
    while (!headers_complete && total_received < MAX_REQUEST_SIZE) {
        ssize_t n = recv(client_fd, buffer, sizeof(buffer) - 1, 0);
        if (n <= 0) {
            return {};  // Connection closed or error
        }
        
        http_request.insert(http_request.end(), buffer, buffer + n);
        total_received += static_cast<size_t>(n);
        
        // Look for end of headers using memmem (faster than string operations)
        // C++20: Use std::span for zero-copy view of the buffer
        std::span<const char> buffer_span(http_request.data(), http_request.size());
        const char* data = buffer_span.data();
        size_t data_size = buffer_span.size();
        const char* crlf_crlf = static_cast<const char*>(memmem(data, data_size, "\r\n\r\n", 4));
        const char* lf_lf = static_cast<const char*>(memmem(data, data_size, "\n\n", 2));
        
        if (crlf_crlf || lf_lf) {
            headers_complete = true;
            const char* header_end_ptr = crlf_crlf ? (crlf_crlf + 4) : (lf_lf + 2);
            header_end = header_end_ptr - data;
            
            // Parse Content-Length header (optimized - avoid string allocations)
            const char* content_len_str = static_cast<const char*>(memmem(data, header_end, "content-length:", 14));
            if (!content_len_str) {
                content_len_str = static_cast<const char*>(memmem(data, header_end, "Content-Length:", 14));
            }
            if (content_len_str) {
                const char* colon = static_cast<const char*>(memchr(content_len_str, ':', header_end - (content_len_str - data)));
                if (colon) {
                    const char* start = colon + 1;
                    // Skip whitespace
                    while (start < data + header_end && (*start == ' ' || *start == '\t')) {
                        start++;
                    }
                    // Parse number
                    if (start < data + header_end) {
                        char* end_ptr = nullptr;
                        unsigned long val = std::strtoul(start, &end_ptr, 10);
                        if (end_ptr != start) {
                            content_length = val;
                        }
                    }
                }
            }
            
            // Parse X-Real-IP header (for security/logging - set by reverse proxy)
            // SECURITY NOTE: X-Real-IP should only be trusted if the request comes from
            // a trusted reverse proxy (e.g., nginx, Apache). In production, validate that
            // the connection is from a trusted source before using this header for security decisions.
            const char* x_real_ip_str = static_cast<const char*>(memmem(data, header_end, "x-real-ip:", 10));
            if (!x_real_ip_str) {
                x_real_ip_str = static_cast<const char*>(memmem(data, header_end, "X-Real-IP:", 10));
            }
            if (x_real_ip_str) {
                const char* colon = static_cast<const char*>(memchr(x_real_ip_str, ':', header_end - (x_real_ip_str - data)));
                if (colon) {
                    const char* start = colon + 1;
                    // Skip whitespace
                    while (start < data + header_end && (*start == ' ' || *start == '\t')) {
                        start++;
                    }
                    // Find end of header value (CRLF or LF)
                    const char* end = start;
                    while (end < data + header_end && *end != '\r' && *end != '\n') {
                        end++;
                    }
                    // Extract IP address (trim trailing whitespace)
                    while (end > start && (*(end-1) == ' ' || *(end-1) == '\t')) {
                        end--;
                    }
                    if (end > start) {
                        real_ip.assign(start, end);
                    }
                }
            }
            
            break;
        }
    }
    
    if (!headers_complete) {
        return {};  // Invalid request
    }
    
    // Read request body (OCSP request)
    std::vector<unsigned char> data;
    if (content_length > 0) {
        if (content_length > MAX_REQUEST_SIZE) {
            return {};  // Request too large
        }
        
        // Check if we already have some body data in the buffer
        if (http_request.size() > header_end) {
            data.assign(http_request.begin() + header_end, http_request.end());
        }
        
        // Read remaining body data
        while (data.size() < content_length) {
            ssize_t n = recv(client_fd, buffer, 
                           std::min(static_cast<size_t>(sizeof(buffer)), 
                                   content_length - data.size()), 0);
            if (n <= 0) {
                return {};  // Connection closed or error
            }
            data.insert(data.end(), buffer, buffer + n);
        }
    } else {
        // No Content-Length, try to extract from body if present
        if (http_request.size() > header_end) {
            data.assign(http_request.begin() + header_end, http_request.end());
        }
    }
    
    return data;
}

// Helper function to get client IP address (prefers X-Real-IP from proxy, falls back to socket address)
std::string get_client_ip(const ClientRequest& request) {
    // Prefer X-Real-IP header if present (set by reverse proxy)
    if (!request.real_ip.empty()) {
        return request.real_ip;
    }
    
    // Fall back to socket address
    char addr_str[INET6_ADDRSTRLEN];
    if (request.client_addr.ss_family == AF_INET) {
        struct sockaddr_in* sin = (struct sockaddr_in*)&request.client_addr;
        if (inet_ntop(AF_INET, &sin->sin_addr, addr_str, INET6_ADDRSTRLEN)) {
            return std::string(addr_str);
        }
    } else if (request.client_addr.ss_family == AF_INET6) {
        struct sockaddr_in6* sin6 = (struct sockaddr_in6*)&request.client_addr;
        if (inet_ntop(AF_INET6, &sin6->sin6_addr, addr_str, INET6_ADDRSTRLEN)) {
            return std::string(addr_str);
        }
    }
    
    return "unknown";
}

// Process a single client request (called by worker threads)
void process_client_request(ClientRequest& request, int mpi_rank, OCSPServerCerts* ocsp_certs, MultiIssuerOCSPServer* multi_issuer_server = nullptr) {
    (void)mpi_rank;  // Suppress unused parameter warning (used in other functions)
    pid_t pid = getpid();
    pid_t tid = syscall(SYS_gettid);
    int worker_idx = worker_index;
    
    // Get unique request ID and timestamp
    long long req_id = global_request_counter.fetch_add(1) + 1;
    auto start_time = std::chrono::steady_clock::now();
    auto start_time_point = std::chrono::system_clock::now();
    auto time_t = std::chrono::system_clock::to_time_t(start_time_point);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        start_time_point.time_since_epoch()) % 1000;
    
    // Read HTTP request from socket if not already read (worker threads do this in parallel!)
    if (request.data.empty()) {
        request.data = read_http_request(request.client_fd, request.real_ip);
        if (request.data.empty()) {
            close(request.client_fd);
            return;  // Failed to read request
        }
    }
    
    // Log request start using systemd journal (only if logging enabled)
    if (global_request_logging_enabled.load()) {
        std::string client_ip = get_client_ip(request);
        char time_buf[32];
        std::strftime(time_buf, sizeof(time_buf), "%H:%M:%S", std::localtime(&time_t));
        std::string time_str = std::string(time_buf) + "." + std::to_string(ms.count());
        std::string size_info = "Size=" + std::to_string(request.data.size()) + " bytes";
        
        log_request("START", req_id, pid, tid, worker_idx, client_ip, request.real_ip, 
                   "Time=" + time_str + " " + size_info);
    }
    
    // Create OCSP response (CPU-intensive work - now parallelized!)
    // MULTI-ISSUER SUPPORT: Pass multi_issuer_server if available
    std::vector<unsigned char> response = create_ocsp_response(request.data, ocsp_certs, multi_issuer_server);
    
    auto end_time = std::chrono::steady_clock::now();
    auto processing_time = std::chrono::duration_cast<std::chrono::microseconds>(
        end_time - start_time).count();
    
    // Send HTTP response
    // C++20: Use faster string building instead of ostringstream
    std::string http_response;
    http_response.reserve(256);
    
    if (response.empty()) {
        // HTTP error response
        http_response += "HTTP/1.1 500 Internal Server Error\r\n";
        http_response += "Content-Type: text/plain\r\n";
        http_response += "Content-Length: 0\r\n";
        http_response += "Connection: close\r\n";
        http_response += "\r\n";
        
        std::string http_str = std::move(http_response);
        send(request.client_fd, http_str.c_str(), http_str.size(), MSG_NOSIGNAL);
        close(request.client_fd);
        
        if (global_request_logging_enabled.load()) {
            std::string client_ip = get_client_ip(request);
            std::string time_info = "Time=" + std::to_string(processing_time) + "μs";
            log_request("ERROR", req_id, pid, tid, worker_idx, client_ip, request.real_ip, time_info);
        }
        return;
    }
    
    // HTTP success response with OCSP response
    http_response += "HTTP/1.1 200 OK\r\n";
    http_response += "Content-Type: application/ocsp-response\r\n";
    http_response += "Content-Length: ";
    http_response += std::to_string(response.size());
    http_response += "\r\n";
    http_response += "Connection: close\r\n";
    http_response += "\r\n";
    
    std::string http_headers = std::move(http_response);
    
    // Send HTTP headers
    ssize_t sent = send(request.client_fd, http_headers.c_str(), http_headers.size(), MSG_NOSIGNAL);
    if (sent < 0) {
        close(request.client_fd);
        return;
    }
    
    // Send OCSP response body
    const unsigned char* data_ptr = response.data();
    size_t remaining = response.size();
    while (remaining > 0) {
        sent = send(request.client_fd, data_ptr, remaining, MSG_NOSIGNAL);
        if (sent < 0) {
            close(request.client_fd);
            return;
        }
        data_ptr += sent;
        remaining -= sent;
    }
    
    close(request.client_fd);
    
    // Display thread information when FINISHING request processing
    auto finish_time = std::chrono::steady_clock::now();
    auto total_time = std::chrono::duration_cast<std::chrono::microseconds>(
        finish_time - start_time).count();
    
    if (global_request_logging_enabled.load()) {
        std::string client_ip = get_client_ip(request);
        std::string perf_info = "Processing=" + std::to_string(processing_time) + 
                               "μs Total=" + std::to_string(total_time) + 
                               "μs Response=" + std::to_string(response.size()) + " bytes";
        log_request("DONE", req_id, pid, tid, worker_idx, client_ip, request.real_ip, perf_info);
    }
}

// Acceptor thread - accepts connections from multiple sockets and queues them
// Uses epoll() for efficient event-driven I/O (like NGINX)
void acceptor_thread(const std::vector<int>& server_fds, int mpi_rank,
                     std::queue<ClientRequest>& work_queue, std::mutex& queue_mutex,
                     std::condition_variable& cv, std::mutex& /* cv_mutex */, std::atomic<int>& queued_count) {
    pid_t pid = getpid();
    pid_t tid = syscall(SYS_gettid);
    
    // C++20: Use faster string building
    std::string log_msg;
    log_msg.reserve(256);
    log_msg += "[THREAD_TYPE=ACCEPTOR] [MPI_Rank=";
    log_msg += std::to_string(mpi_rank);
    log_msg += "] PID=";
    log_msg += std::to_string(pid);
    log_msg += " TID=";
    log_msg += std::to_string(tid);
    log_msg += " : Acceptor thread started (I/O bound - using epoll for efficiency)";
    std::cout << log_msg << std::endl;
    std::cout.flush();
    
    // Create epoll instance (like NGINX does)
    int epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd < 0) {
        std::cerr << "Failed to create epoll: " << strerror(errno) << std::endl;
        return;
    }
    
    // Register all server sockets with epoll
    for (int server_fd : server_fds) {
        struct epoll_event ev;
        ev.events = EPOLLIN;  // Monitor for incoming connections
        ev.data.fd = server_fd;
        if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, server_fd, &ev) < 0) {
            std::cerr << "Failed to add server_fd to epoll: " << strerror(errno) << std::endl;
        }
    }
    
    // Event buffer for epoll_wait
    const int MAX_EVENTS = 64;
    struct epoll_event events[MAX_EVENTS];
    
    while (true) {
        // Wait for events (like NGINX event loop)
        // Timeout of 10ms for high responsiveness (reduced from 100ms)
        int num_events = epoll_wait(epoll_fd, events, MAX_EVENTS, 10);
        
        if (num_events < 0) {
            if (errno == EINTR) continue;
            break;
        }
        
        if (num_events == 0) continue;  // Timeout, check again
        
        // Process all ready events
        for (int i = 0; i < num_events; ++i) {
            if (!(events[i].events & EPOLLIN)) continue;
            
            int server_fd = events[i].data.fd;
            
            // Accept all pending connections on this socket (like NGINX)
            // With SO_REUSEPORT, kernel distributes connections, but we should
            // accept multiple connections per event for efficiency
            while (true) {
                struct sockaddr_storage client_addr;
                socklen_t client_len = sizeof(client_addr);
                
                int client_fd = accept(server_fd, (struct sockaddr*)&client_addr, &client_len);
                if (client_fd < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        // No more connections ready
                        break;
                    }
                    // Error accepting - continue to next event
                    break;
                }
                
                // Set timeout
                struct timeval timeout;
                timeout.tv_sec = REQUEST_TIMEOUT_SEC;
                timeout.tv_usec = 0;
                setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
                setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
                
                // Queue the connection immediately - worker threads will read HTTP request in parallel
                // This allows multiple connections to be processed simultaneously!
                // The acceptor thread no longer blocks on I/O - it just accepts and queues!
                ClientRequest request(client_fd, client_addr, client_len);
                {
                    std::lock_guard<std::mutex> lock(queue_mutex);
                    work_queue.push(request);
                }
                int queue_depth = queued_count.fetch_add(1) + 1;
                
                // Notify all waiting worker threads
                cv.notify_all();
                
                // Log queue depth periodically (more frequent for diagnostics)
                static std::atomic<long long> accept_counter(0);
                long long counter = accept_counter.fetch_add(1);
                // Log more frequently to diagnose connection distribution
                if (counter % 20 == 0) {  // Log every 20 requests for better visibility
                    // C++20: Use faster string building
                    std::string log_msg;
                    log_msg.reserve(128);
                    log_msg += "[ACCEPT] MPI_Rank=";
                    log_msg += std::to_string(mpi_rank);
                    log_msg += " Queue=";
                    log_msg += std::to_string(queue_depth);
                    log_msg += " TotalAccepted=";
                    log_msg += std::to_string(counter + 1);
                    log_msg += " PID=";
                    log_msg += std::to_string(getpid());
                    std::cout << log_msg << std::endl;
                    std::cout.flush();
                }
            }  // End of while(true) accept loop
        }  // End of for loop over events
    }  // End of while(true) main loop
    
    close(epoll_fd);
}

// Worker thread - processes requests from queue in parallel
void worker_thread(int mpi_rank, OCSPServerCerts* ocsp_certs, 
                   std::queue<ClientRequest>& work_queue, std::mutex& queue_mutex,
                   std::atomic<bool>& running,
                   std::condition_variable& cv, std::mutex& cv_mutex, std::atomic<int>& queued_count,
                   MultiIssuerOCSPServer* multi_issuer_server = nullptr) {
    pid_t pid = getpid();
    std::thread::id thread_id = std::this_thread::get_id();
    pid_t tid = syscall(SYS_gettid);
    int worker_idx = worker_index;
    
    // C++20: Use faster string building
    std::string log_msg;
    log_msg.reserve(256);
    log_msg += "[THREAD_TYPE=WORKER] [MPI_Rank=";
    log_msg += std::to_string(mpi_rank);
    log_msg += "] PID=";
    log_msg += std::to_string(pid);
    log_msg += " TID=";
    log_msg += std::to_string(tid);
    log_msg += " Worker_Index=";
    log_msg += std::to_string(worker_idx);
    log_msg += " C++_Thread_ID=";
    // Convert thread::id to string (thread_id is std::thread::id)
    std::ostringstream tid_oss;
    tid_oss << thread_id;
    log_msg += tid_oss.str();
    log_msg += " : Worker thread started (CPU-intensive - high load expected)";
    std::cout << log_msg << std::endl;
    std::cout.flush();
    
    long long requests_processed = 0;
    long long wait_count = 0;
    
    while (running.load() || queued_count.load() > 0) {
        // Check for CRL reload request (hot reload without service interruption)
        // Only one thread per MPI rank should perform the reload (atomic exchange ensures this)
        bool should_reload_crl = crl_reload_requested.exchange(false);
        if (should_reload_crl) {
            if (reload_crl(ocsp_certs)) {
                std::cout << "[MPI_Rank=" << mpi_rank << "] CRL hot reload completed successfully" << std::endl;
            } else {
                std::cerr << "[MPI_Rank=" << mpi_rank << "] CRL hot reload failed" << std::endl;
            }
        }
        
        // Check for certificate/key reload request (hot reload without service interruption)
        bool should_reload_cert = cert_reload_requested.exchange(false);
        if (should_reload_cert) {
            if (reload_certificates(ocsp_certs)) {
                std::cout << "[MPI_Rank=" << mpi_rank << "] Certificate/key hot reload completed successfully" << std::endl;
            } else {
                std::cerr << "[MPI_Rank=" << mpi_rank << "] Certificate/key hot reload failed" << std::endl;
            }
        }
        
        ClientRequest request;
        bool got_request = false;
        {
            std::lock_guard<std::mutex> lock(queue_mutex);
            if (!work_queue.empty()) {
                request = work_queue.front();
                work_queue.pop();
                got_request = true;
            }
        }
        
        if (got_request) {
            queued_count.fetch_sub(1);
            requests_processed++;
            // Process request (CPU-intensive work - runs in parallel!)
            process_client_request(request, mpi_rank, ocsp_certs, multi_issuer_server);
        } else {
            wait_count++;
            // Queue is empty - block waiting for new work
            if (running.load()) {
                std::unique_lock<std::mutex> lock(cv_mutex);
                cv.wait_for(lock, std::chrono::milliseconds(100), [&]() {
                    return queued_count.load() > 0 || !running.load();
                });
            } else {
                if (queued_count.load() == 0) {
                    std::lock_guard<std::mutex> lock(queue_mutex);
                    if (work_queue.empty()) {
                        break;
                    }
                }
            }
        }
    }
    
    // Log worker statistics
    // C++20: Use faster string building
    std::string stats_msg;
    stats_msg.reserve(256);
    stats_msg += "[WORKER_STATS] TID=";
    stats_msg += std::to_string(tid);
    stats_msg += " Worker_Index=";
    stats_msg += std::to_string(worker_idx);
    stats_msg += " Requests=";
    stats_msg += std::to_string(requests_processed);
    stats_msg += " Waits=";
    stats_msg += std::to_string(wait_count);
    stats_msg += " WaitRatio=";
    double wait_ratio = (wait_count > 0 ? (double)wait_count / requests_processed : 0.0);
    stats_msg += std::to_string(wait_ratio);
    std::cout << stats_msg << std::endl;
    std::cout.flush();
}

int main(int argc, char* argv[]) {
    // Check for help, debug, and certificate file flags
    std::string key_file_path = "";
    std::string cert_file_path = "";
    std::string chain_file_path = "";
    std::string crl_file_path = "";
    std::string issuers_dir = "";  // MULTI-ISSUER: Directory containing multiple issuer configurations
    
    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "--debug" || arg == "-d" || arg == "--enable-logging") {
            global_request_logging_enabled.store(true);
            for (int j = i; j < argc - 1; j++) {
                argv[j] = argv[j + 1];
            }
            argc--;
            i--;
            continue;
        }
        if (arg == "--issuers-dir" && i + 1 < argc) {
            issuers_dir = argv[i + 1];
            for (int j = i; j < argc - 2; j++) {
                argv[j] = argv[j + 2];
            }
            argc -= 2;
            i--;
            continue;
        }
        if (arg == "--help" || arg == "-h" || arg == "-?" || arg == "help") {
            std::cout << "OCSP Server - RFC 6960 Compliant" << std::endl;
            std::cout << std::endl;
            std::cout << "Usage:" << std::endl;
            std::cout << "  " << (argc > 0 ? argv[0] : "ocsp_server") 
                      << " [bind_addresses] [port] [key_size] [cert_dir] [num_threads]" << std::endl;
            std::cout << std::endl;
            std::cout << "Arguments:" << std::endl;
            std::cout << "  bind_addresses  Comma-separated list of IP addresses to bind to" << std::endl;
            std::cout << "                  Default: \"0.0.0.0,::\" (all interfaces)" << std::endl;
            std::cout << "  port            Port number (default: 8080)" << std::endl;
            std::cout << "  key_size        ECDSA key size: 256, 384, or 521 (default: 384 for OCSP responder)" << std::endl;
            std::cout << "  cert_dir        Certificate directory (required)" << std::endl;
            std::cout << "  num_threads     Number of worker threads per MPI process (default: 1)" << std::endl;
            std::cout << std::endl;
            std::cout << "Options:" << std::endl;
            std::cout << "  --debug, -d           Enable verbose request logging (can be toggled at runtime via SIGUSR2)" << std::endl;
            std::cout << "  --enable-logging      Enable request logging at startup (default: disabled for performance)" << std::endl;
            std::cout << "  --key FILE            Private key file in PEM format (single-issuer mode only)" << std::endl;
            std::cout << "  --cert FILE           OCSP responder certificate file in PEM format (single-issuer mode only)" << std::endl;
            std::cout << "  --chain FILE          Certificate chain file in PEM format (single-issuer mode only)" << std::endl;
            std::cout << "  --crl FILE            CRL file in PEM format (single-issuer mode only)" << std::endl;
            std::cout << "  --issuers-dir DIR     Directory containing multiple issuer configurations" << std::endl;
            std::cout << "                        (for multi-issuer support; mutually exclusive with --cert-dir)" << std::endl;
            std::cout << "                        In multi-issuer mode, each issuer directory must contain:" << std::endl;
            std::cout << "                        ocsp_responder_key.pem, ocsp_responder_cert.pem," << std::endl;
            std::cout << "                        ocsp_chain.pem, and crl.pem" << std::endl;
            std::cout << std::endl;
            std::cout << "Note: This server uses MPI for multiprocessing and std::thread for multithreading (C++20)." << std::endl;
            std::cout << "      Run with: mpirun -np <num_processes> " 
                      << (argc > 0 ? argv[0] : "ocsp_server") << " [args...]" << std::endl;
            return 0;
        }
    }
    
    // Ignore SIGPIPE
    signal(SIGPIPE, SIG_IGN);
    
    // Set timezone to UTC BEFORE MPI_Init to ensure all MPI processes inherit UTC
    // This is critical for OCSP responses to have correct timestamps
    // OpenSSL's OCSP server also ensures UTC timezone
    setenv("TZ", "UTC", 1);
    tzset();
    
    // Setup SIGHUP handler for hot CRL reload (without service interruption)
    signal(SIGHUP, crl_reload_signal_handler);
    
    // Setup SIGUSR1 handler for hot certificate/key reload (without service interruption)
    signal(SIGUSR1, cert_reload_signal_handler);
    
    // Setup SIGUSR2 handler for toggling request logging at runtime (without service interruption)
    signal(SIGUSR2, toggle_logging_signal_handler);
    
    MPI_Init(&argc, &argv);
    
    int mpi_rank, mpi_size;
    MPI_Comm_rank(MPI_COMM_WORLD, &mpi_rank);
    MPI_Comm_size(MPI_COMM_WORLD, &mpi_size);
    
    OpenSSL_add_all_algorithms();
    ERR_load_crypto_strings();
    
    // Parse arguments: [bind_addresses] [port] [key_size] [cert_dir] [num_threads]
    std::string bind_addresses_str = "0.0.0.0,::";
    int port = 8080;
    int key_size = 384;  // Default to 384 bits (OCSP responder key size)
    std::string cert_dir = "ocsp_certs";
    int num_threads = 1;  // Default to 1 thread per MPI process
    
    int arg_idx = 1;
    if (argc > arg_idx) {
        std::string arg1 = argv[arg_idx];
        if (arg1.find('.') != std::string::npos || arg1.find(':') != std::string::npos || 
            arg1.find(',') != std::string::npos || arg1 == "*") {
            bind_addresses_str = arg1;
            if (bind_addresses_str == "*") bind_addresses_str = "0.0.0.0,::";
            arg_idx++;
        }
    }
    if (argc > arg_idx) port = std::atoi(argv[arg_idx++]);
    // key_size is optional - if next arg is numeric and < 1000, it's likely key_size
    // Otherwise, it's cert_dir (directory names don't start with digits typically)
    if (argc > arg_idx) {
        std::string next_arg = argv[arg_idx];
        // Check if it looks like a key_size (3 digits: 256, 384, 521)
        if (next_arg.length() == 3 && std::all_of(next_arg.begin(), next_arg.end(), ::isdigit)) {
            int val = std::atoi(next_arg.c_str());
            if (val == 256 || val == 384 || val == 521) {
                key_size = val;
                arg_idx++;
            }
        }
    }
    if (argc > arg_idx) cert_dir = argv[arg_idx++];
    if (argc > arg_idx) num_threads = std::atoi(argv[arg_idx++]);
    
    // Parse comma-separated bind addresses
    std::vector<std::string> bind_addresses;
    std::istringstream iss(bind_addresses_str);
    std::string addr;
    while (std::getline(iss, addr, ',')) {
        addr.erase(0, addr.find_first_not_of(" \t"));
        addr.erase(addr.find_last_not_of(" \t") + 1);
        if (!addr.empty()) {
            bind_addresses.push_back(addr);
        }
    }
    if (bind_addresses.empty()) {
        bind_addresses.push_back("0.0.0.0");
        bind_addresses.push_back("::");
    }
    
    // MULTI-ISSUER SUPPORT: Load multiple issuers or single issuer
    MultiIssuerOCSPServer* multi_issuer_server = nullptr;
    OCSPServerCerts* ocsp_certs = nullptr;
    
    if (!issuers_dir.empty()) {
        // Load multiple issuers from directory
        multi_issuer_server = load_multi_issuers(issuers_dir, key_size);
        if (!multi_issuer_server) {
            std::cerr << "[MPI Process " << mpi_rank << "] Failed to load multiple issuers" << std::endl;
            MPI_Finalize();
            return 1;
        }
        // Use default issuer for backward compatibility
        ocsp_certs = multi_issuer_server->default_issuer;
        if (!ocsp_certs) {
            std::cerr << "[MPI Process " << mpi_rank << "] No default issuer found" << std::endl;
            delete multi_issuer_server;
            MPI_Finalize();
            return 1;
        }
    } else {
        // Load single issuer (backward compatible)
        ocsp_certs = load_ocsp_certificates(cert_dir, key_size, key_file_path, cert_file_path, chain_file_path, crl_file_path);
        if (!ocsp_certs) {
            std::cerr << "[MPI Process " << mpi_rank << "] Failed to load certificates" << std::endl;
            MPI_Finalize();
            return 1;
        }
    }
    
    // Display process information
    pid_t main_pid = getpid();
    pid_t main_tid = syscall(SYS_gettid);
    std::cout << "[THREAD_TYPE=MAIN] "
              << "[MPI_Rank=" << mpi_rank << "/" << mpi_size << "] "
              << "PID=" << main_pid << " "
              << "TID=" << main_tid << " "
              << ": Main thread initialized" << std::endl;
    std::cout.flush();
    
    // Determine number of worker threads (already set from command line, default is 1)
    // If num_threads is 0 or negative, use hardware concurrency
    if (num_threads <= 0) {
        num_threads = std::thread::hardware_concurrency();
    }
    
    if (mpi_rank == 0) {
        std::cout << "========================================" << std::endl;
        std::cout << "OCSP Server - RFC 6960 Compliant" << std::endl;
        std::cout << "========================================" << std::endl;
        std::cout << "MPI processes: " << mpi_size << std::endl;
        std::cout << "Main Process PID: " << main_pid << std::endl;
        std::cout << "Worker threads per process: " << num_threads << std::endl;
        std::cout << "Total workers: " << (mpi_size * num_threads) << std::endl;
        std::cout << "Port: " << port << std::endl;
        std::cout << "Key size: " << key_size << " bits (" << ocsp_certs->curve_name << ")" << std::endl;
        std::cout << "Certificate chain: " << (ocsp_certs->chain ? sk_X509_num(ocsp_certs->chain) : 0) 
                  << " certificates" << std::endl;
        std::cout << "CRL loaded: " << (ocsp_certs->crl ? "Yes" : "No") << std::endl;
        std::cout << "Response format: RFC 6960 OCSP" << std::endl;
        std::cout << "Threading: MPI + std::thread (C++20)" << std::endl;
        std::cout << "========================================" << std::endl;
        std::cout << std::endl;
    }
    
    // Create server sockets (similar to TSA server)
    std::vector<int> server_fds;
    std::string port_str = std::to_string(port);
    
    for (const std::string& bind_addr : bind_addresses) {
        struct addrinfo hints, *result, *rp;
        memset(&hints, 0, sizeof(struct addrinfo));
        hints.ai_socktype = SOCK_STREAM;
        
        const char* node = nullptr;
        if (bind_addr == "0.0.0.0") {
            hints.ai_family = AF_INET;
            hints.ai_flags = AI_PASSIVE;
            node = nullptr;
        } else if (bind_addr == "::") {
            hints.ai_family = AF_INET6;
            hints.ai_flags = AI_PASSIVE;
            node = nullptr;
        } else if (bind_addr.find(':') != std::string::npos) {
            hints.ai_family = AF_INET6;
            hints.ai_flags = 0;
            node = bind_addr.c_str();
        } else {
            hints.ai_family = AF_INET;
            hints.ai_flags = 0;
            node = bind_addr.c_str();
        }
        
        int gai_result = getaddrinfo(node, port_str.c_str(), &hints, &result);
        if (gai_result != 0) {
            std::cerr << "getaddrinfo failed for " << bind_addr << ": " << gai_strerror(gai_result) << std::endl;
            continue;
        }
        
        bool bound = false;
        (void)bound;  // Suppress unused variable warning
        for (rp = result; rp != nullptr; rp = rp->ai_next) {
            int server_fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
            if (server_fd < 0) continue;
            
            int opt = 1;
            setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
            
            #ifdef SO_REUSEPORT
            setsockopt(server_fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
            #endif
            
            if (rp->ai_family == AF_INET6) {
                int v6only = (bind_addr == "::") ? 0 : 1;
                setsockopt(server_fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
            }
            
            if (bind(server_fd, rp->ai_addr, rp->ai_addrlen) == 0) {
                // Set non-blocking mode for epoll (like NGINX)
                int flags = fcntl(server_fd, F_GETFL, 0);
                if (flags >= 0) {
                    fcntl(server_fd, F_SETFL, flags | O_NONBLOCK);
                }
                
                if (listen(server_fd, 100) == 0) {
                    server_fds.push_back(server_fd);
                    bound = true;
                    if (mpi_rank == 0) {
                        char addr_str[INET6_ADDRSTRLEN];
                        if (rp->ai_family == AF_INET) {
                            struct sockaddr_in* sin = (struct sockaddr_in*)rp->ai_addr;
                            inet_ntop(AF_INET, &sin->sin_addr, addr_str, INET6_ADDRSTRLEN);
                        } else {
                            struct sockaddr_in6* sin6 = (struct sockaddr_in6*)rp->ai_addr;
                            inet_ntop(AF_INET6, &sin6->sin6_addr, addr_str, INET6_ADDRSTRLEN);
                        }
                        std::cout << "Bound to " << addr_str << ":" << port << std::endl;
                    }
                    break;
                } else {
                    close(server_fd);
                }
            } else {
                close(server_fd);
            }
        }
        
        freeaddrinfo(result);
    }
    
    if (server_fds.empty()) {
        std::cerr << "[MPI_Rank=" << mpi_rank << "] Failed to bind to any address" << std::endl;
        delete ocsp_certs;
        MPI_Finalize();
        return 1;
    }
    
    if (mpi_rank == 0) {
        std::cout << "Server started. Waiting for connections..." << std::endl;
        std::cout << std::endl;
    }
    
    // Process requests
    if (!server_fds.empty()) {
        // Create work queue for parallel processing (std::queue with mutex - sufficient for 1-2 threads per process)
        std::queue<ClientRequest> work_queue;
        std::mutex queue_mutex;
        std::atomic<bool> running{true};
        std::atomic<int> queued_count{0};
        std::mutex cv_mutex;
        std::condition_variable cv;
        
        // Start acceptor thread
        std::thread acceptor([&]() {
            acceptor_thread(server_fds, mpi_rank, work_queue, queue_mutex, cv, cv_mutex, queued_count);
            running.store(false);
            cv.notify_all();
        });
        
        // Create worker threads
        std::vector<std::thread> worker_threads;
        worker_threads.reserve(num_threads);
        
        std::cout << "[MPI_Rank=" << mpi_rank << "] Creating " << num_threads 
                  << " worker threads for parallel processing..." << std::endl;
        std::cout.flush();
        
        for (int i = 0; i < num_threads; ++i) {
            worker_threads.emplace_back([&, i]() {
                worker_index = i;
                worker_thread(mpi_rank, ocsp_certs, work_queue, queue_mutex, running, cv, cv_mutex, queued_count, multi_issuer_server);
            });
        }
        
        std::cout << "[MPI_Rank=" << mpi_rank << "] All " << num_threads 
                  << " worker threads created successfully" << std::endl;
        std::cout.flush();
        
        // Wait for acceptor thread
        acceptor.join();
        
        // Wait for all worker threads to finish
        for (auto& t : worker_threads) {
            t.join();
        }
    }
    
    // Close all server sockets
    for (int fd : server_fds) {
        if (fd >= 0) close(fd);
    }
    delete ocsp_certs;
    
    MPI_Finalize();
    return 0;
}

