/* Host tests for SHA-256: kernel/sha256.goo, and sha256() in kernel/crypto.c.
 *
 * Links the objects of the x86 kernel: see tests/host/i386/runtime.c.
 *
 * The first values are the published examples of FIPS 180-4. Python's hashlib
 * gives all the others, except where a comment says so.
 *
 * Build and run: make host-test
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypto.h"
#include "security.h"

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL: %s:%d: %s: ", __FILE__, __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        exit(1); \
    } \
} while (0)

/* What kernel/crypto.c needs from the rest of the kernel. */
static bool access_allowed = true;

void log_message(log_level_t level, const char *format, ...) {
    (void)level; (void)format;
}

bool security_validate_memory_access(void *addr, size_t size, bool write) {
    (void)addr; (void)size; (void)write;
    return access_allowed;
}

bool security_generate_random(void *buffer, size_t size) {
    (void)buffer; (void)size;
    return false;
}

static uint8_t hex_digit(char c) {
    return (uint8_t)(c <= '9' ? c - '0' : c - 'a' + 10);
}

static sha256_digest_t from_hex(const char *hex) {
    sha256_digest_t digest;
    for (size_t i = 0; i < sizeof(digest.bytes); i++) {
        digest.bytes[i] = (uint8_t)(hex_digit(hex[2 * i]) << 4 | hex_digit(hex[2 * i + 1]));
    }
    return digest;
}

static void check_digest(const char *name, const sha256_digest_t *got, const char *hex) {
    sha256_digest_t want = from_hex(hex);
    for (size_t i = 0; i < sizeof(want.bytes); i++) {
        CHECK(got->bytes[i] == want.bytes[i], "%s: byte %zu is %u, want %u", name, i,
              got->bytes[i], want.bytes[i]);
    }
}

static void add_text(sha256_t *hash, const char *text) {
    for (; *text != '\0'; text++) sha256_add(hash, (uint8_t)*text);
}

/* ── Tests ────────────────────────────────────────────────────── */

#define TWO_BLOCKS "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"

/* 55 bytes is the longest text that leaves space for the length in its last
 * block. 64 fills a block. */
static void test_known_answers(void) {
    static const struct { const char *name, *text; uint32_t times; const char *digest; } cases[] = {
        { "empty", "", 0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
        { "abc", "abc", 1, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
        { "two blocks", TWO_BLOCKS, 1,
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" },
        { "a million", "a", 1000000,
          "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0" },
        { "55", "a", 55, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318" },
        { "56", "a", 56, "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a" },
        { "63", "a", 63, "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34" },
        { "64", "a", 64, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb" },
        { "65", "a", 65, "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0" },
        { "119", "a", 119, "31eba51c313a5c08226adf18d4a359cfdfd8d2e816b13f4af952f7ea6584dcfb" },
        { "120", "a", 120, "2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c" },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        sha256_t hash;
        sha256_digest_t digest;
        sha256_init(&hash);
        for (uint32_t n = 0; n < cases[i].times; n++) add_text(&hash, cases[i].text);
        sha256_finish(&hash, &digest);
        check_digest(cases[i].name, &digest, cases[i].digest);
    }
}

/* One digest over the digests of all texts from 0 to 256 bytes. */
static void test_every_length(void) {
    static uint8_t text[256];
    sha256_t all;
    sha256_digest_t digest;
    for (uint32_t i = 0; i < sizeof(text); i++) text[i] = (uint8_t)(i * 7u + 1u);
    sha256_init(&all);
    for (size_t size = 0; size <= sizeof(text); size++) {
        CHECK(sha256(text, size, &digest), "%zu bytes", size);
        for (size_t i = 0; i < sizeof(digest.bytes); i++) sha256_add(&all, digest.bytes[i]);
    }
    sha256_finish(&all, &digest);
    check_digest("every length", &digest,
                 "37dd9d1e3ceed64e7a41ab875cdd742b7cf9ba3411a131bc2636a72c19eba8aa");
}

/* The length of such a text in bits needs more than 32 bits. To hash one takes
 * seconds, so this sets the count of blocks. The values come from a separate
 * implementation that starts with the same count. */
static void test_long_length(void) {
    static const struct { uint32_t blocks; const char *digest; } cases[] = {
        { 0x00abcdefu, "2e9f6e169c3122e130353e52c8f5cc097a7523d446efed65d47dc0eba36bb049" },
        { 0xfffffff0u, "9483879f6c7b08082110398361294e579b6cde027931ec5b15326bde2184387b" },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        sha256_t hash;
        sha256_digest_t digest;
        sha256_init(&hash);
        hash.blocks = cases[i].blocks;
        add_text(&hash, "abc");
        sha256_finish(&hash, &digest);
        check_digest("long length", &digest, cases[i].digest);
    }
}

/* Two texts in turns. Each hash keeps its own state, also between the pieces. */
static void test_hashes_are_independent(void) {
    sha256_t a, b;
    sha256_digest_t digest;
    sha256_init(&a);
    sha256_init(&b);
    for (uint32_t i = 0; i < 120u; i++) {
        sha256_add(&a, 'a');
        if (i < sizeof(TWO_BLOCKS) - 1u) sha256_add(&b, (uint8_t)TWO_BLOCKS[i]);
    }
    sha256_finish(&a, &digest);
    check_digest("first of two", &digest,
                 "2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c");
    sha256_finish(&b, &digest);
    check_digest("second of two", &digest,
                 "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

    /* An init removes all of the last text. */
    sha256_init(&a);
    add_text(&a, "abc");
    sha256_finish(&a, &digest);
    check_digest("second use", &digest,
                 "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

static void test_equal_reads_every_bit(void) {
    const sha256_digest_t digest = from_hex(
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    sha256_digest_t other = digest;
    CHECK(sha256_equal(&digest, &other) == 1, "equal digests");
    for (uint32_t bit = 0; bit < 256u; bit++) {
        other.bytes[bit / 8u] ^= (uint8_t)(1u << bit % 8u);
        CHECK(sha256_equal(&digest, &other) == 0 && sha256_equal(&other, &digest) == 0,
              "bit %u", bit);
        other = digest;
    }
    /* Two differences that cancel each other in a sum or an exclusive or. */
    other.bytes[0] ^= 1u;
    other.bytes[31] ^= 1u;
    CHECK(sha256_equal(&digest, &other) == 0, "two equal differences");
    CHECK(sha256_equal(NULL, &digest) == 0 && sha256_equal(&digest, NULL) == 0 &&
          sha256_equal(NULL, NULL) == 0, "NULL");
}

/* A refused hash must not leave a digest that looks good. */
static void test_refused_data_gives_no_digest(void) {
    static const uint8_t text[] = "abc";
    sha256_digest_t digest, before;
    memset(&digest, 0x5a, sizeof(digest));
    before = digest;
    access_allowed = false;
    CHECK(!sha256(text, 3, &digest), "data that the kernel must not read");
    access_allowed = true;
    CHECK(!sha256(NULL, 3, &digest), "no data");
    CHECK(!sha256(text, 3, NULL), "no digest");
    CHECK(memcmp(&digest, &before, sizeof(digest)) == 0, "the digest changed");
    CHECK(sha256(NULL, 0, &digest), "empty data");
    check_digest("empty data", &digest,
                 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    sha256_init(NULL);
    sha256_add(NULL, 0);
    sha256_finish(NULL, &digest);
}

/* A damaged count can give a wrong digest, but no access outside the hash. */
static void test_damaged_count_stays_in_block(void) {
    static struct { uint8_t before[64]; sha256_t hash; uint8_t after[64]; } memory;
    static const uint32_t counts[] = { 64u, 65u, 127u, 0x80000000u, UINT32_MAX };
    for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
        sha256_digest_t digest;
        memset(&memory, 0xee, sizeof(memory));
        sha256_init(&memory.hash);
        memory.hash.used = counts[i];
        for (uint32_t n = 0; n < 200u; n++) sha256_add(&memory.hash, n);
        memory.hash.used = counts[i];
        sha256_finish(&memory.hash, &digest);
        for (size_t n = 0; n < sizeof(memory.before); n++) {
            CHECK(memory.before[n] == 0xeeu && memory.after[n] == 0xeeu, "count %u", counts[i]);
        }
    }
}

int main(void) {
    static const struct { const char *name; void (*run)(void); } tests[] = {
        { "known_answers", test_known_answers },
        { "every_length", test_every_length },
        { "long_length", test_long_length },
        { "hashes_are_independent", test_hashes_are_independent },
        { "equal_reads_every_bit", test_equal_reads_every_bit },
        { "refused_data_gives_no_digest", test_refused_data_gives_no_digest },
        { "damaged_count_stays_in_block", test_damaged_count_stays_in_block },
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        tests[i].run();
        printf("PASS: %s\n", tests[i].name);
    }
    return 0;
}
