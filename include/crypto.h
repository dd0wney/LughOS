#ifndef CRYPTO_H
#define CRYPTO_H

#include "lugh.h"

/**
 * Initialize the cryptography subsystem
 */
void crypto_init(void);

/**
 * Generate a cryptographic signature for a message
 * 
 * @param data Pointer to data to sign
 * @param data_len Length of data
 * @param signature Buffer to store signature (must be at least 32 bytes)
 * @param sig_len Size of signature buffer
 * @return true if signature was generated successfully
 */
bool crypto_sign(const void* data, size_t data_len, void* signature, size_t sig_len);

/**
 * Verify a cryptographic signature for a message
 * 
 * @param data Pointer to data to verify
 * @param data_len Length of data
 * @param signature Buffer containing signature 
 * @param sig_len Size of signature
 * @return true if signature is valid
 */
bool crypto_verify(const void* data, size_t data_len, const void* signature, size_t sig_len);

/**
 * Generate a secure hash of data
 * 
 * @param data Pointer to data to hash
 * @param data_len Length of data
 * @param hash Buffer to store hash (must be at least 32 bytes)
 * @param hash_len Size of hash buffer
 * @return true if hash was generated successfully
 */
bool crypto_hash(const void* data, size_t data_len, void* hash, size_t hash_len);

/**
 * Encrypt data using system key
 * 
 * @param data Pointer to plaintext data
 * @param data_len Length of data
 * @param output Buffer to store encrypted data (must be at least data_len + 16 bytes)
 * @param output_len Size of output buffer
 * @param actual_len Actual size of encrypted data
 * @return true if encryption was successful
 */
bool crypto_encrypt(const void* data, size_t data_len, void* output, size_t output_len, size_t* actual_len);

/**
 * Decrypt data using system key
 * 
 * @param data Pointer to encrypted data
 * @param data_len Length of data
 * @param output Buffer to store decrypted data
 * @param output_len Size of output buffer
 * @param actual_len Actual size of decrypted data
 * @return true if decryption was successful
 */
bool crypto_decrypt(const void* data, size_t data_len, void* output, size_t output_len, size_t* actual_len);

uint32_t compute_sha256(const uint8_t *data, size_t len);

/* ── SHA-256 (FIPS 180-4) ──────────────────────────────────────────
 *
 * Equal digests mean equal data. A digest does not say who made the data:
 * anyone who can change both can make them agree.
 */
typedef struct {
    uint8_t bytes[32];
} sha256_digest_t;

/**
 * Hash data in one call.
 *
 * @param data Data to hash; NULL is allowed if size is 0
 * @param size Size of the data in bytes
 * @param digest Receives the digest
 * @return true on success; false if a pointer is missing or the kernel must not
 *         read the data, and then the digest does not change
 */
bool sha256(const void *data, size_t size, sha256_digest_t *digest);

/* The time of the comparison does not depend on the digests. Returns 1 if
 * they are equal, or 0. NULL is equal to nothing. */
int sha256_equal(const sha256_digest_t *a, const sha256_digest_t *b);

/* Hash data in pieces (kernel/sha256.goo): init, one add for each byte, finish.
 * The fields belong to these functions. After the finish, only an init makes
 * the hash usable again. */
typedef struct {
    uint32_t state[8];
    uint8_t  block[64];
    uint32_t used;      /* bytes in block */
    uint32_t blocks;    /* blocks already in state */
} sha256_t;

void sha256_init(sha256_t *hash);
void sha256_add(sha256_t *hash, uint32_t byte);
void sha256_finish(sha256_t *hash, sha256_digest_t *digest);

#endif /* CRYPTO_H */
