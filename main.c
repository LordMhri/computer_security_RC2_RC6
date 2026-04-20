#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "rc2.h"
#include "rc6.h"

/* Shared helpers for printing and comparing test blocks. */

static void print_hex(const char *label, const uint8_t *buf, int len)
{
    printf("%-18s ", label);
    for (int i = 0; i < len; i++) printf("%02x", buf[i]);
    printf("\n");
}

static int memneq(const uint8_t *a, const uint8_t *b, int len)
{
    for (int i = 0; i < len; i++)
        if (a[i] != b[i]) return 1;
    return 0;
}

/* Known-answer tests for the RC2 block cipher implementation. */

/*
 * Known-answer test vectors from RFC 2268, Section 4.
 * Format: { key, key_len, effective_bits, plaintext, expected_ciphertext }
 */
static const struct {
    const uint8_t key[16];
    int           key_len;
    int           eff_bits;
    uint8_t       pt[8];
    uint8_t       ct[8];
} rc2_vectors[] = {
    /* All-zero key and plaintext with a 63-bit effective key. */
    {
        {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
        8, 63,
        {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
        {0xeb,0xb7,0x73,0xf9,0x93,0x27,0x8e,0xff}
    },
    /* All-ones key and plaintext with the full 64-bit key strength. */
    {
        {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff},
        8, 64,
        {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff},
        {0x27,0x8b,0x27,0xe4,0x2e,0x2f,0x0d,0x49}
    },
    /* Nontrivial RFC 2268 vector that catches byte-order mistakes. */
    {
        {0x30,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
        8, 64,
        {0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x01},
        {0x30,0x64,0x9e,0xdf,0x9b,0xe7,0xd2,0xc2}
    },
};

static int test_rc2(void)
{
    int failures = 0;
    printf("=== RC2 Tests ===\n");

    for (int v = 0; v < (int)(sizeof(rc2_vectors)/sizeof(rc2_vectors[0])); v++) {
        RC2_KEY ctx;
        uint8_t block[8];

        rc2_setup(&ctx,
                  rc2_vectors[v].key,
                  rc2_vectors[v].key_len,
                  rc2_vectors[v].eff_bits);

        /* Encrypt first so the result can be checked against the published vector. */
        memcpy(block, rc2_vectors[v].pt, 8);
        rc2_encrypt(&ctx, block);

        printf("Vector %d:\n", v + 1);
        print_hex("  plaintext:", rc2_vectors[v].pt, 8);
        print_hex("  encrypted:", block, 8);
        print_hex("  expected: ", rc2_vectors[v].ct, 8);

        if (memneq(block, rc2_vectors[v].ct, 8)) {
            printf("  ENCRYPT MISMATCH\n");
            failures++;
        } else {
            printf("  encrypt OK\n");
        }

        /* Decryption should return the block to the original plaintext. */
        rc2_decrypt(&ctx, block);
        if (memneq(block, rc2_vectors[v].pt, 8)) {
            printf("  DECRYPT MISMATCH\n");
            failures++;
        } else {
            printf("  decrypt OK\n");
        }
        printf("\n");
    }
    return failures;
}

/* Known-answer tests for the RC6-32/20/16 implementation. */

/*
 * Known-answer vectors from the RC6 AES submission paper, Appendix B.
 * All use RC6-32/20/16 (128-bit key, 20 rounds).
 */
static const struct {
    uint8_t key[16];
    uint8_t pt[16];
    uint8_t ct[16];
} rc6_vectors[] = {
    /* All-zero key and plaintext. */
    {
        {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
         0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
        {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
         0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
        {0x8f,0xc3,0xa5,0x36,0x56,0xb1,0xf7,0x78,
         0xc1,0x29,0xdf,0x4e,0x98,0x48,0xa4,0x1e}
    },
    /* Mixed key and plaintext bytes from the RC6 submission paper. */
    {
        {0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
         0x01,0x12,0x23,0x34,0x45,0x56,0x67,0x78},
        {0x02,0x13,0x24,0x35,0x46,0x57,0x68,0x79,
         0x8a,0x9b,0xac,0xbd,0xce,0xdf,0xe0,0xf1},
        {0x52,0x4e,0x19,0x2f,0x47,0x15,0xc6,0x23,
         0x1f,0x51,0xf6,0x36,0x7e,0xa4,0x3f,0x18}
    },
};

static int test_rc6(void)
{
    int failures = 0;
    printf("=== RC6 Tests ===\n");

    for (int v = 0; v < (int)(sizeof(rc6_vectors)/sizeof(rc6_vectors[0])); v++) {
        RC6_KEY ctx;
        uint8_t block[16];

        rc6_setup(&ctx, rc6_vectors[v].key, 16);

        /* Encrypt and compare against the published ciphertext. */
        memcpy(block, rc6_vectors[v].pt, 16);
        rc6_encrypt(&ctx, block);

        printf("Vector %d:\n", v + 1);
        print_hex("  plaintext:", rc6_vectors[v].pt, 16);
        print_hex("  encrypted:", block, 16);
        print_hex("  expected: ", rc6_vectors[v].ct, 16);

        if (memneq(block, rc6_vectors[v].ct, 16)) {
            printf("  ENCRYPT MISMATCH\n");
            failures++;
        } else {
            printf("  encrypt OK\n");
        }

        /* Decryption should return the block to the original plaintext. */
        rc6_decrypt(&ctx, block);
        if (memneq(block, rc6_vectors[v].pt, 16)) {
            printf("  DECRYPT MISMATCH\n");
            failures++;
        } else {
            printf("  decrypt OK\n");
        }
        printf("\n");
    }
    return failures;
}

/* Run every known-answer test and return a failing status on mismatch. */

int main(void)
{
    int total = 0;
    total += test_rc2();
    total += test_rc6();

    if (total == 0)
        printf("All tests passed.\n");
    else
        printf("%d test(s) FAILED.\n", total);

    return total ? 1 : 0;
}
