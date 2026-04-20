#include "rc6.h"
#include <string.h>

/* 32-bit left / right rotation */
static inline uint32_t rol32(uint32_t x, int n)
{
    n &= 31;
    if (n == 0)
        return x;
    return (x << n) | (x >> (32 - n));
}
static inline uint32_t ror32(uint32_t x, int n)
{
    n &= 31;
    if (n == 0)
        return x;
    return (x >> n) | (x << (32 - n));
}

/*
 * rc6_setup: generate 44 subkeys from a 16/24/32-byte user key.
 *
 * Three-pass mixing interleaves the subkey array S[] and the key array L[],
 * with data-dependent rotations ((A+B) mod 32) providing thorough diffusion.
 */
void rc6_setup(RC6_KEY *ctx, const uint8_t *key, int key_len)
{
    uint32_t L[8];   /* max 256-bit key: 8 words */
    int      c = (key_len + 3) / 4;   /* number of 32-bit words in key */
    int      i, j, s;
    uint32_t A, B;

    /* Pack the user key into little-endian 32-bit words. */
    memset(L, 0, sizeof(L));
    for (i = 0; i < key_len; i++)
        L[i / 4] |= (uint32_t)key[i] << (8 * (i % 4));

    /* Seed the subkey array with the standard RC6 constants. */
    ctx->S[0] = RC6_P32;
    for (i = 1; i < RC6_SUBKEYS; i++)
        ctx->S[i] = ctx->S[i - 1] + RC6_Q32;

    /* Mix the key words and subkeys together until each affects the other. */
    A = B = 0;
    i = j = 0;
    s = 3 * (c > RC6_SUBKEYS ? c : RC6_SUBKEYS);  /* 3 * max(c, 44) */

    for (int k = 0; k < s; k++) {
        A = ctx->S[i] = rol32(ctx->S[i] + A + B, 3);
        B = L[j]      = rol32(L[j] + A + B, (int)((A + B) & 31));
        i = (i + 1) % RC6_SUBKEYS;
        j = (j + 1) % c;
    }
}

/*
 * rc6_encrypt: encrypt one 16-byte block in-place.
 *
 * Registers A, B, C, D are loaded as four little-endian 32-bit words.
 * Pre-whiten B and D, run 20 rounds, post-whiten A and C.
 */
void rc6_encrypt(const RC6_KEY *ctx, uint8_t block[16])
{
    uint32_t A, B, C, D, t, u, tmp;
    int i;

    /* Load registers (little-endian) */
    A = (uint32_t)block[ 0] | ((uint32_t)block[ 1] << 8)
      | ((uint32_t)block[ 2] << 16) | ((uint32_t)block[ 3] << 24);
    B = (uint32_t)block[ 4] | ((uint32_t)block[ 5] << 8)
      | ((uint32_t)block[ 6] << 16) | ((uint32_t)block[ 7] << 24);
    C = (uint32_t)block[ 8] | ((uint32_t)block[ 9] << 8)
      | ((uint32_t)block[10] << 16) | ((uint32_t)block[11] << 24);
    D = (uint32_t)block[12] | ((uint32_t)block[13] << 8)
      | ((uint32_t)block[14] << 16) | ((uint32_t)block[15] << 24);

    /* Pre-whitening */
    B += ctx->S[0];
    D += ctx->S[1];

    /* 20 core rounds */
    for (i = 1; i <= RC6_ROUNDS; i++) {
        t   = rol32(B * (2 * B + 1), 5);   /* f(B) <<< lg(w) = 5 */
        u   = rol32(D * (2 * D + 1), 5);   /* f(D) <<< 5 */
        A   = rol32(A ^ t, (int)(u & 31)) + ctx->S[2 * i];
        C   = rol32(C ^ u, (int)(t & 31)) + ctx->S[2 * i + 1];
        /* Rotate the working registers for the next round. */
        tmp = A; A = B; B = C; C = D; D = tmp;
    }

    /* Post-whitening */
    A += ctx->S[2 * RC6_ROUNDS + 2];
    C += ctx->S[2 * RC6_ROUNDS + 3];

    /* Store registers (little-endian) */
    block[ 0] = (uint8_t)(A);       block[ 1] = (uint8_t)(A >> 8);
    block[ 2] = (uint8_t)(A >> 16); block[ 3] = (uint8_t)(A >> 24);
    block[ 4] = (uint8_t)(B);       block[ 5] = (uint8_t)(B >> 8);
    block[ 6] = (uint8_t)(B >> 16); block[ 7] = (uint8_t)(B >> 24);
    block[ 8] = (uint8_t)(C);       block[ 9] = (uint8_t)(C >> 8);
    block[10] = (uint8_t)(C >> 16); block[11] = (uint8_t)(C >> 24);
    block[12] = (uint8_t)(D);       block[13] = (uint8_t)(D >> 8);
    block[14] = (uint8_t)(D >> 16); block[15] = (uint8_t)(D >> 24);
}

/*
 * rc6_decrypt: decrypt one 16-byte block in-place.
 *
 * Exact inverse of rc6_encrypt:
 *   - undo post-whitening
 *   - run 20 rounds in reverse (register rotation and operations inverted)
 *   - undo pre-whitening
 */
void rc6_decrypt(const RC6_KEY *ctx, uint8_t block[16])
{
    uint32_t A, B, C, D, t, u, tmp;
    int i;

    /* Load registers */
    A = (uint32_t)block[ 0] | ((uint32_t)block[ 1] << 8)
      | ((uint32_t)block[ 2] << 16) | ((uint32_t)block[ 3] << 24);
    B = (uint32_t)block[ 4] | ((uint32_t)block[ 5] << 8)
      | ((uint32_t)block[ 6] << 16) | ((uint32_t)block[ 7] << 24);
    C = (uint32_t)block[ 8] | ((uint32_t)block[ 9] << 8)
      | ((uint32_t)block[10] << 16) | ((uint32_t)block[11] << 24);
    D = (uint32_t)block[12] | ((uint32_t)block[13] << 8)
      | ((uint32_t)block[14] << 16) | ((uint32_t)block[15] << 24);

    /* Undo post-whitening */
    A -= ctx->S[2 * RC6_ROUNDS + 2];
    C -= ctx->S[2 * RC6_ROUNDS + 3];

    /* 20 rounds in reverse */
    for (i = RC6_ROUNDS; i >= 1; i--) {
        /* Move the working registers back to their previous round positions. */
        tmp = D; D = C; C = B; B = A; A = tmp;
        /* Recompute t and u from current B and D (already restored) */
        t = rol32(B * (2 * B + 1), 5);
        u = rol32(D * (2 * D + 1), 5);
        /* Undo the round operations */
        C = ror32(C - ctx->S[2 * i + 1], (int)(t & 31)) ^ u;
        A = ror32(A - ctx->S[2 * i],     (int)(u & 31)) ^ t;
    }

    /* Undo pre-whitening */
    B -= ctx->S[0];
    D -= ctx->S[1];

    /* Store registers */
    block[ 0] = (uint8_t)(A);       block[ 1] = (uint8_t)(A >> 8);
    block[ 2] = (uint8_t)(A >> 16); block[ 3] = (uint8_t)(A >> 24);
    block[ 4] = (uint8_t)(B);       block[ 5] = (uint8_t)(B >> 8);
    block[ 6] = (uint8_t)(B >> 16); block[ 7] = (uint8_t)(B >> 24);
    block[ 8] = (uint8_t)(C);       block[ 9] = (uint8_t)(C >> 8);
    block[10] = (uint8_t)(C >> 16); block[11] = (uint8_t)(C >> 24);
    block[12] = (uint8_t)(D);       block[13] = (uint8_t)(D >> 8);
    block[14] = (uint8_t)(D >> 16); block[15] = (uint8_t)(D >> 24);
}
