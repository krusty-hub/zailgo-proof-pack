/* Relation sieve for ZAILGO Ch04 Stratum II class-group index calculus.
 * Input file format:
 *   line1: D (decimal, negative)
 *   line2: B (factor base size)
 *   then B lines: p r   (r^2 = D mod p, 0<=r<p)
 * Output lines (stdout):
 *   REL <a_idx_csv> <B> <x> <fac_csv> <cofactor>
 *   fac_csv: idx:exp pairs (exp>=1) for FB primes dividing Q(x)
 *   cofactor: 1 (full relation) or a prime <= 2^27 (partial)
 * Method: A = product of 4 distinct FB primes in [2^50, 2^62],
 * B via CRT (B = r_i mod p_i, B = 1 mod 4), Q(x)=A x^2+B x+C,
 * log-sieve over x in [-X, X], exact trial division of candidates.
 * Candidates with gcd(Q(x), A) > 1 are skipped.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <gmp.h>

#define X 65536
#define LP_BITS 21
#define SLACK 12.0

static mpz_t D, absD;
static int B;
static unsigned long *P;
static unsigned long *R;
static double *LOGP;

static unsigned long modinv_ul(unsigned long a, unsigned long m) {
    long t = 0, newt = 1;
    long r = (long)m, newr = (long)(a % m);
    while (newr) {
        long q = r / newr;
        long tmp = t - q * newt; t = newt; newt = tmp;
        tmp = r - q * newr; r = newr; newr = tmp;
    }
    if (t < 0) t += (long)m;
    return (unsigned long)t;
}

/* CRT: x = a1 mod m1, x = a2 mod m2, gcd=1 */
static void crt2(mpz_t out, mpz_t a1, mpz_t m1, mpz_t a2, mpz_t m2) {
    mpz_t inv, t;
    mpz_inits(inv, t, NULL);
    mpz_invert(inv, m1, m2);
    mpz_sub(t, a2, a1);
    mpz_mul(t, t, inv);
    mpz_mod(t, t, m2);
    mpz_mul(t, t, m1);
    mpz_add(out, a1, t);
    mpz_clears(inv, t, NULL);
}

static unsigned long long rng_state = 88172645463325252ULL;
static unsigned long long rnd(void) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return rng_state;
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: torus_sieve fb.txt max_relations\n"); return 1; }
    FILE *f = fopen(argv[1], "r");
    if (!f) { perror("fb file"); return 1; }
    int max_rel = atoi(argv[2]);
    if (argc >= 4) rng_state = strtoull(argv[3], NULL, 10) | 1ULL;
    mpz_inits(D, absD, NULL);
    char buf[8192];
    if (!fgets(buf, sizeof buf, f)) return 1;
    mpz_set_str(D, buf, 10);
    mpz_abs(absD, D);
    if (!fgets(buf, sizeof buf, f)) return 1;
    B = atoi(buf);
    P = malloc(B * sizeof(unsigned long));
    R = malloc(B * sizeof(unsigned long));
    LOGP = malloc(B * sizeof(double));
    for (int i = 0; i < B; i++) {
        if (!fgets(buf, sizeof buf, f)) return 1;
        unsigned long p, r;
        sscanf(buf, "%lu %lu", &p, &r);
        P[i] = p; R[i] = r; LOGP[i] = log2((double)p);
    }
    fclose(f);

    double *sieve = malloc((2 * X + 1) * sizeof(double));
    mpz_t A, Bv, C, Q, tmp, m1, a1, m2, a2;
    mpz_inits(A, Bv, C, Q, tmp, m1, a1, m2, a2, NULL);
    int emitted = 0;
    long a_trials = 0;

    while (emitted < max_rel) {
        /* pick 5 distinct FB primes with product in [2^50, 2^64] */
        int idx[5];
        mpz_set_ui(A, 1);
        int ok = 0;
        for (int attempt = 0; attempt < 200 && !ok; attempt++) {
            mpz_set_ui(A, 1);
            int used[5] = {-1, -1, -1, -1, -1};
            for (int k = 0; k < 5; k++) {
                int j;
                do { j = (int)(rnd() % (unsigned)B); }
                while (j == used[0] || j == used[1] || j == used[2] || j == used[3] || j == used[4]);
                used[k] = j;
                mpz_mul_ui(A, A, P[j]);
            }
            size_t bits = mpz_sizeinbase(A, 2);
            if (bits >= 50 && bits <= 64) {
                memcpy(idx, used, sizeof idx);
                ok = 1;
            }
        }
        if (!ok) continue;
        a_trials++;
        /* B via CRT: B = 1 mod 4; B = R[idx[k]] mod P[idx[k]] */
        mpz_set_ui(a1, 1); mpz_set_ui(m1, 4);
        for (int k = 0; k < 5; k++) {
            mpz_set_ui(a2, R[idx[k]]);
            mpz_set_ui(m2, P[idx[k]]);
            crt2(Bv, a1, m1, a2, m2);
            mpz_set(a1, Bv);
            mpz_mul(m1, m1, m2);
        }
        /* Bv in [0, 4A); center it */
        mpz_mul_ui(tmp, A, 2);
        if (mpz_cmp(Bv, tmp) > 0) {
            mpz_mul_ui(tmp, A, 4);
            mpz_sub(Bv, Bv, tmp);
        }
        /* C = (B^2 - D) / (4A) */
        mpz_mul(C, Bv, Bv);
        mpz_sub(C, C, D);
        mpz_mul_ui(tmp, A, 4);
        mpz_tdiv_q(C, C, tmp);
        double logQ0 = log2(mpz_get_d(C)) + 1.0;
        double threshold = logQ0 - LP_BITS - SLACK;

        memset(sieve, 0, (2 * X + 1) * sizeof(double));
        /* precompute B mod p, A mod p per prime on the fly */
        for (int i = 0; i < B; i++) {
            unsigned long p = P[i];
            unsigned long am = mpz_fdiv_ui(A, p);
            unsigned long bm = mpz_fdiv_ui(Bv, p);
            int inA = (idx[0] == i || idx[1] == i || idx[2] == i || idx[3] == i || idx[4] == i);
            if (inA) {
                /* Q(x) = B x + C (mod p): root x = -C * B^{-1} */
                unsigned long cm = mpz_fdiv_ui(C, p);
                unsigned long root = (p - cm) % p;
                root = (root * modinv_ul(bm, p)) % p;
                long start = (long)root;
                while (start > X) start -= (long)p;
                while (start < -X) start += (long)p;
                for (long x = start; x <= X; x += (long)p) sieve[x + X] += LOGP[i];
                continue;
            }
            unsigned long inv2a = modinv_ul((2 * am) % p, p);
            for (int s = 0; s < 2; s++) {
                unsigned long rr = (s == 0) ? R[i] : (p - R[i]) % p;
                unsigned long num = (rr + p - bm) % p;
                unsigned long root = (num * inv2a) % p;
                long start = (long)root;
                while (start > X) start -= (long)p;
                while (start < -X) start += (long)p;
                for (long x = start; x <= X; x += (long)p) sieve[x + X] += LOGP[i];
            }
        }
        /* candidates */
        for (long x = -X; x <= X && emitted < max_rel; x++) {
            if (sieve[x + X] < threshold) continue;
            /* Q(x) = A x^2 + B x + C */
            mpz_set_si(tmp, x);
            mpz_mul(Q, A, tmp);
            mpz_mul(Q, Q, tmp);
            mpz_mul(tmp, Bv, tmp);
            /* tmp overwritten: recompute Bx term */
            mpz_set_si(tmp, x);
            mpz_mul(tmp, Bv, tmp);
            mpz_add(Q, Q, tmp);
            mpz_add(Q, Q, C);
            if (mpz_sgn(Q) <= 0) continue;
            mpz_gcd(tmp, Q, A);
            if (mpz_cmp_ui(tmp, 1) != 0) continue;
            /* trial divide */
            mpz_t rem; mpz_init_set(rem, Q);
            int fac_idx[64]; int fac_exp[64]; int nfac = 0;
            for (int i = 0; i < B; i++) {
                if (mpz_cmp_ui(rem, 1) == 0) break;
                unsigned long p = P[i];
                if (mpz_fdiv_ui(rem, p) != 0) continue;
                int e = 0;
                while (mpz_fdiv_ui(rem, p) == 0) {
                    mpz_tdiv_q_ui(rem, rem, p);
                    e++;
                }
                fac_idx[nfac] = i; fac_exp[nfac] = e; nfac++;
                if (nfac >= 64) break;
            }
            int good = 0;
            if (mpz_cmp_ui(rem, 1) == 0) good = 1;
            else if (mpz_sizeinbase(rem, 2) <= LP_BITS && mpz_probab_prime_p(rem, 10)) good = 1;
            if (good) {
                printf("REL %d,%d,%d,%d,%d ", idx[0], idx[1], idx[2], idx[3], idx[4]);
                gmp_printf("%Zd %ld ", Bv, x);
                for (int k = 0; k < nfac; k++) {
                    if (k) printf(",");
                    printf("%d:%d", fac_idx[k], fac_exp[k]);
                }
                gmp_printf(" %Zd\n", rem);
                fflush(stdout);
                emitted++;
            }
            mpz_clear(rem);
        }
        if (a_trials % 200 == 0)
            fprintf(stderr, "A trials %ld emitted %d\n", a_trials, emitted);
    }
    fprintf(stderr, "done: %d relations from %ld A values\n", emitted, a_trials);
    return 0;
}
