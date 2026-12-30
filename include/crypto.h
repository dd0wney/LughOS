#ifndef CRYPTO_H
#define CRYPTO_H

#include "lugh.h"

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
