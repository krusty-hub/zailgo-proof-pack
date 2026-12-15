/* Row-style HNF (upper triangular) of a square nonsingular integer
 * matrix, computed mod D = |det A| with augmented D*I rows so all
 * transforms stay unimodular over Z (Hafner-McCurley).
 * Input (stdin): n, then D (decimal), then n*n integers (row-major).
 * Output (stdout): H entries row-major, one per line as decimal.
 * H upper triangular, H = U * A, prod diag = D,
 * 0 <= H[i][j] < H[j][j] for i < j.
 */
#include <stdio.h>
#include <stdlib.h>
#include <gmp.h>

static int n;
static mpz_t D;
static mpz_t *A; /* (2n) x n : A[r*n+j] */

/* rows r1,r2 transform: new1 = u*r1 + v*r2; new2 = s*r1 + t*r2 (mod D) */
static void row_transform(int r1, int r2, mpz_t u, mpz_t v, mpz_t s, mpz_t t) {
    mpz_t x, y;
    mpz_inits(x, y, NULL);
    for (int k = 0; k < n; k++) {
        mpz_mul(x, u, A[r1*n+k]);
        mpz_addmul(x, v, A[r2*n+k]);
        mpz_mod(x, x, D);
        mpz_mul(y, s, A[r1*n+k]);
        mpz_addmul(y, t, A[r2*n+k]);
        mpz_mod(y, y, D);
        mpz_set(A[r1*n+k], x);
        mpz_set(A[r2*n+k], y);
    }
    mpz_clears(x, y, NULL);
}

int main(void) {
    if (scanf("%d", &n) != 1) return 1;
    mpz_init(D);
    gmp_scanf("%Zd", D);
    int rows = 2 * n;
    A = malloc((size_t)rows * n * sizeof(mpz_t));
    for (int i = 0; i < rows * n; i++) mpz_init(A[i]);
    for (int i = 0; i < n * n; i++) {
        gmp_scanf("%Zd", A[i]);
        mpz_mod(A[i], A[i], D);
    }
    for (int i = 0; i < n; i++) {
        mpz_set(A[(n + i) * n + i], D);
    }
    mpz_t g, u, v, s, t, q;
    mpz_inits(g, u, v, s, t, q, NULL);

    for (int j = 0; j < n; j++) {
        /* eliminate A[r][j] for all rows r != j with r >= j (including
         * augmented rows) via gcd transforms with row j. Augmented row
         * n+j has entry D at col j: including it makes pivot divide D. */
        for (int r = j + 1; r < rows; r++) {
            if (mpz_sgn(A[r*n+j]) == 0) continue;
            mpz_gcdext(g, u, v, A[j*n+j], A[r*n+j]);
            mpz_tdiv_q(s, A[r*n+j], g);
            mpz_neg(s, s);
            mpz_tdiv_q(t, A[j*n+j], g);
            row_transform(j, r, u, v, s, t);
        }
        if (mpz_sgn(A[j*n+j]) == 0) {
            mpz_set(A[j*n+j], D);
        }
    }
    /* reduction pass: 0 <= H[i][j] < H[j][j] for i<j */
    for (int j = 0; j < n; j++) {
        for (int i = 0; i < j; i++) {
            if (mpz_sgn(A[i*n+j]) == 0) continue;
            mpz_tdiv_q(q, A[i*n+j], A[j*n+j]);
            if (mpz_sgn(q) == 0) continue;
            for (int k = j; k < n; k++) {
                mpz_submul(A[i*n+k], q, A[j*n+k]);
                mpz_mod(A[i*n+k], A[i*n+k], D);
            }
        }
    }
    for (int i = 0; i < n * n; i++) {
        gmp_printf("%Zd\n", A[i]);
    }
    return 0;
}
