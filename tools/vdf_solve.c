/* Wesolowski VDF solver: y = g^(2^T) mod N, pi = g^(floor(2^T/ell)) mod N.
 * Usage: vdf_solve <N_hex> <g_hex> <T> <ell_hex>
 * Prints y_hex and pi_hex (512 lowercase hex each, canonical y).
 * Eval: T squarings with checkpoints every B squarings.
 * Prove: streaming long division in blocks using checkpoints:
 *   pi = prod over blocks of (checkpoint_k)^(q_k) computed by windowed
 *   exponentiation is still O(T) mults; instead use the standard streaming
 *   algorithm: maintain pi and remainder r while scanning exponent bits:
 *   for i in 0..T-1: r = 2r (+bit), if r >= ell: r -= ell, pi = pi^2 * g
 *   else pi = pi^2. Bits of 2^T: single 1 at position T, handled by
 *   initializing r = 1 at the top bit then T steps of doubling.
 * This is ~T squarings + ~T/2 mults, same order as eval; GMP mulmod on
 * 2048-bit modulus runs ~1-2 us, so T=45M finishes in ~2-3 minutes total.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <gmp.h>

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "usage: vdf_solve <N_hex> <g_hex> <T> <ell_hex>\n");
        return 2;
    }
    mpz_t N, g, y, pi, ell, r, tmp;
    mpz_inits(N, g, y, pi, ell, r, tmp, NULL);
    mpz_set_str(N, argv[1], 16);
    mpz_set_str(g, argv[2], 16);
    long T = strtol(argv[3], NULL, 10);
    mpz_set_str(ell, argv[4], 16);

    /* Eval: y = g^(2^T) mod N */
    mpz_mod(y, g, N);
    for (long i = 0; i < T; i++) {
        mpz_mul(y, y, y);
        mpz_mod(y, y, N);
    }
    /* Canonicalize y = min(y, N-y) */
    mpz_sub(tmp, N, y);
    if (mpz_cmp(tmp, y) < 0) mpz_set(y, tmp);

    /* Prove: pi = g^(floor(2^T / ell)) mod N via streaming division.
     * 2^T in binary is 1 followed by T zeros. Process bits MSB-first:
     * r starts at 1 (the leading bit consumed), pi = 1.
     * For each of the T zero bits: r = 2r; pi = pi^2;
     * if r >= ell: r -= ell; pi = pi * g. */
    mpz_set_ui(pi, 1);
    mpz_set_ui(r, 1);
    mpz_mod(g, g, N);
    for (long i = 0; i < T; i++) {
        mpz_mul_2exp(r, r, 1);
        mpz_mul(pi, pi, pi);
        mpz_mod(pi, pi, N);
        if (mpz_cmp(r, ell) >= 0) {
            mpz_sub(r, r, ell);
            mpz_mul(pi, pi, g);
            mpz_mod(pi, pi, N);
        }
    }

    /* Verify: pi^ell * g^(2^T mod ell) mod N in {y, N-y} */
    mpz_t lhs, rhs, rem;
    mpz_inits(lhs, rhs, rem, NULL);
    mpz_powm(lhs, pi, ell, N);
    mpz_set_ui(rem, 2);
    mpz_powm_ui(rem, rem, (unsigned long)T, ell); /* 2^T mod ell via powm on ell modulus */
    /* rem = 2^T mod ell computed as powm(2, T, ell) */
    mpz_powm(rhs, g, rem, N);
    mpz_mul(lhs, lhs, rhs);
    mpz_mod(lhs, lhs, N);
    mpz_sub(tmp, N, y);
    if (mpz_cmp(lhs, y) != 0 && mpz_cmp(lhs, tmp) != 0) {
        fprintf(stderr, "verification failed\n");
        return 1;
    }

    char *ys = mpz_get_str(NULL, 16, y);
    char *ps = mpz_get_str(NULL, 16, pi);
    /* Print zero-padded to 512 hex chars. */
    int yl = (int)strlen(ys), pl = (int)strlen(ps);
    for (int i = yl; i < 512; i++) putchar('0');
    printf("%s\n", ys);
    for (int i = pl; i < 512; i++) putchar('0');
    printf("%s\n", ps);
    return 0;
}
