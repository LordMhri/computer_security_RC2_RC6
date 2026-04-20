#ifndef RC6_H
#define RC6_H

#include <stdint.h>

/* RC6-32/20/b: w=32, r=20 rounds, b=16/24/32 bytes key */
#define RC6_ROUNDS   20
#define RC6_SUBKEYS  (2 * RC6_ROUNDS + 4)   /* 44 */

/* Magic constants derived from e and phi */
#define RC6_P32  UINT32_C(0xB7E15163)
#define RC6_Q32  UINT32_C(0x9E3779B9)

/* Expanded key: 44 x 32-bit subkeys */
typedef struct {
    uint32_t S[RC6_SUBKEYS];
} RC6_KEY;

/*
 * Setup: expand key of key_len bytes (16, 24, or 32) into S[0..43].
 */
void rc6_setup(RC6_KEY *ctx, const uint8_t *key, int key_len);

/* Encrypt one 16-byte block in-place (little-endian registers). */
void rc6_encrypt(const RC6_KEY *ctx, uint8_t block[16]);

/* Decrypt one 16-byte block in-place. */
void rc6_decrypt(const RC6_KEY *ctx, uint8_t block[16]);

#endif /* RC6_H */
