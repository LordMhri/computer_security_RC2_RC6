#include "rc2.h"
#include <string.h>

/*
 * rc2_setup: expand user key into 64 x 16-bit subkey words.
 *
 * key          : raw key bytes (1-128 bytes)
 * key_len      : length of key in bytes
 * effective_bits: effective key strength in bits (1-1024).
 *                 Pass (key_len * 8) for full strength.
 */
void rc2_setup(RC2_KEY *ctx,
               const uint8_t *key, int key_len,
               int effective_bits)
{
    uint8_t L[128];
    int i, T, T1, T8;

    /* Start with the user key, then expand it to RC2's full 128-byte buffer. */
    T = key_len;
    for (i = 0; i < T; i++)
        L[i] = key[i];

    for (i = T; i < 128; i++)
        L[i] = PITABLE[(L[i - 1] + L[i - T]) & 0xFF];

    /* Apply the effective-key-size mask used by RFC 2268. */
    T1 = effective_bits;
    T8 = (T1 + 7) / 8;          /* number of effective key bytes */

    /*
     * Mask the byte at position (128 - T8) so that the top
     * (8*T8 - T1) bits are zeroed, capping usable entropy.
     */
    L[128 - T8] = PITABLE[L[128 - T8] & (0xFF >> (7 & -T1))];

    /* Recompute bytes below the mask using PITABLE. */
    for (i = 127 - T8; i >= 0; i--)
        L[i] = PITABLE[(L[i + 1] ^ L[i + T8]) & 0xFF];

    /* Store the expanded key as the 64 little-endian words used by the rounds. */
    for (i = 0; i < 64; i++)
        ctx->K[i] = (uint16_t)(L[2 * i] | ((uint16_t)L[2 * i + 1] << 8));
}

/* 16-bit left rotation */
static inline uint16_t rol16(uint16_t x, int n)
{
    return (uint16_t)((x << n) | (x >> (16 - n)));
}

/*
 * One mixing round on registers R[0..3].
 * j is the current key index (passed by pointer, advanced here).
 */
static inline void mix(uint16_t R[4], const uint16_t K[64], int *j)
{
    int i;
    for (i = 0; i < 4; i++) {
        R[i] += K[*j]
              + (R[(i + 3) & 3] & R[(i + 2) & 3])
              + (~R[(i + 3) & 3] & R[(i + 1) & 3]);
        R[i] = rol16(R[i], RC2_ROT[i]);
        (*j)++;
    }
}

/*
 * One mashing round on registers R[0..3].
 */
static inline void mash(uint16_t R[4], const uint16_t K[64])
{
    int i;
    for (i = 0; i < 4; i++)
        R[i] += K[R[(i + 3) & 3] & 63];
}

/*
 * rc2_encrypt: encrypt one 8-byte block in-place.
 *
 * Round structure: 5 mix, mash, 6 mix, mash, 5 mix (= 16 mix + 2 mash)
 */
void rc2_encrypt(const RC2_KEY *ctx, uint8_t block[8])
{
    uint16_t R[4];
    int i, j = 0;

    /* Load block into four 16-bit registers (little-endian) */
    for (i = 0; i < 4; i++)
        R[i] = (uint16_t)(block[2 * i] | ((uint16_t)block[2 * i + 1] << 8));

    /* 5 mixing rounds */
    for (i = 0; i < 5; i++) mix(R, ctx->K, &j);
    /* mashing round */
    mash(R, ctx->K);
    /* 6 mixing rounds */
    for (i = 0; i < 6; i++) mix(R, ctx->K, &j);
    /* mashing round */
    mash(R, ctx->K);
    /* 5 mixing rounds */
    for (i = 0; i < 5; i++) mix(R, ctx->K, &j);

    /* Store registers back into block (little-endian) */
    for (i = 0; i < 4; i++) {
        block[2 * i]     = (uint8_t)(R[i] & 0xFF);
        block[2 * i + 1] = (uint8_t)(R[i] >> 8);
    }
}

/* 16-bit right rotation (inverse of rol16) */
static inline uint16_t ror16(uint16_t x, int n)
{
    return (uint16_t)((x >> n) | (x << (16 - n)));
}

/*
 * One inverse mixing round.
 * Processes registers in reverse order (3 to 0) and decrements j before use,
 * so the same key words are consumed in reverse sequence.
 */
static inline void unmix(uint16_t R[4], const uint16_t K[64], int *j)
{
    int i;
    for (i = 3; i >= 0; i--) {
        (*j)--;
        R[i] = ror16(R[i], RC2_ROT[i]);
        R[i] -= K[*j]
              + (R[(i + 3) & 3] & R[(i + 2) & 3])
              + (~R[(i + 3) & 3] & R[(i + 1) & 3]);
    }
}

/*
 * One inverse mashing round.
 * Processes registers 3 to 0; each not-yet-restored register still holds
 * the post-mash value, which is exactly what the forward mash used
 * as its key index, so the same index arithmetic is correct here.
 */
static inline void unmash(uint16_t R[4], const uint16_t K[64])
{
    int i;
    for (i = 3; i >= 0; i--)
        R[i] -= K[R[(i + 3) & 3] & 63];
}

/*
 * rc2_decrypt: decrypt one 8-byte block in-place.
 *
 * Reverse of encrypt: 5 unmix, unmash, 6 unmix, unmash, 5 unmix,
 * with key words consumed from K[63] down to K[0].
 */
void rc2_decrypt(const RC2_KEY *ctx, uint8_t block[8])
{
    uint16_t R[4];
    int i, j = 64;   /* start past the end; unmix decrements before use */

    /* Load block into registers */
    for (i = 0; i < 4; i++)
        R[i] = (uint16_t)(block[2 * i] | ((uint16_t)block[2 * i + 1] << 8));

    /* 5 inverse mixing rounds */
    for (i = 0; i < 5; i++) unmix(R, ctx->K, &j);
    /* inverse mashing round */
    unmash(R, ctx->K);
    /* 6 inverse mixing rounds */
    for (i = 0; i < 6; i++) unmix(R, ctx->K, &j);
    /* inverse mashing round */
    unmash(R, ctx->K);
    /* 5 inverse mixing rounds */
    for (i = 0; i < 5; i++) unmix(R, ctx->K, &j);

    /* Store registers back */
    for (i = 0; i < 4; i++) {
        block[2 * i]     = (uint8_t)(R[i] & 0xFF);
        block[2 * i + 1] = (uint8_t)(R[i] >> 8);
    }
}
