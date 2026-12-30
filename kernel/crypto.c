#include "crypto.h"
#include "security.h"

bool sha256(const void *data, size_t size, sha256_digest_t *digest) {
    if (digest == NULL || (data == NULL && size != 0u)) {
        return false;
    }
    if (size != 0u && !security_validate_memory_access((void *)data, size, false)) {
        log_message(LOG_ERROR, "Security violation in sha256\n");
        return false;
    }
    const uint8_t *bytes = data;
    sha256_t hash;
    sha256_init(&hash);
    for (size_t i = 0; i < size; i++) sha256_add(&hash, bytes[i]);
    sha256_finish(&hash, digest);
    return true;
}
