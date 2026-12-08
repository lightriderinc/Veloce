/*
 * ============================================================================
 * cnb_rng.c — C reference implementation for
 *
 *   "Provable Uniformity and Min-Entropy Bounds from Compound Negative Binomial
 *    Jitter: A Software-Defined TRNG"
 *
 * Copyright (c) 2026 Randy Kuang, Quantropi Inc.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Patent notice: see NOTICE in the repository root.
 *
 * Build:
 *   gcc -O0 -fno-omit-frame-pointer -fno-inline -fno-strict-aliasing \
 *       -fstack-protector-all -pg -o cnb_rng cnb_rng.c -lpthread -lm
 * ============================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <math.h>
#include <time.h>

#ifdef _WIN32
#  include <windows.h>
#endif
#ifdef __linux__
#  include <pthread.h>
#endif

/* ---------------------------------------------------------------
 * Configuration
 * --------------------------------------------------------------- */
#define CNB_N               4
#define CNB_M               4
#define CNB_R               16
#define BYTE_R              256
#define CNB_TIME_SCALE      100ULL

#define CHI2_CRIT_NIBBLE    30.58   /*4-bit nibble*/
#define CHI2_CRIT_BYTE      307.6   /*8-bits*/

#define DEFAULT_BYTES       1000000ULL
#define DEFAULT_SEED        347563409ULL
#define APT_WINDOW          1024    
#define ALPHA_LOG2          20.0    

static const int ARRAY01[CNB_N] = {3, 4, 1, 2};

/* ---------------------------------------------------------------
 * Clock
 * --------------------------------------------------------------- */
static inline uint64_t now_ns(void)
{
#ifdef _WIN32
    static LARGE_INTEGER freq = {0};
    LARGE_INTEGER c;
    if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&c);
    return (uint64_t)(c.QuadPart / freq.QuadPart) * 1000000000ULL
         + (uint64_t)((c.QuadPart % freq.QuadPart) * 1000000000ULL / (uint64_t)freq.QuadPart);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

/* ---------------------------------------------------------------
 * LCG and Mixing
 * --------------------------------------------------------------- */
static uint64_t lcg_seed         = DEFAULT_SEED;
static bool     g_reseed_enabled = true;

static inline uint64_t lcg_next_raw(void) {
    lcg_seed = (lcg_seed * 0x5DEECE66DULL + 0xBULL) & ((1ULL << 48) - 1);
    return lcg_seed;
}
static inline int lcg_next(int bits) { return (int)(lcg_next_raw() >> (48 - bits)); }

static int lcg_next_int(int n) {
    if (n <= 0) return 0;
    if ((n & -n) == n) return (int)((n * (long long)lcg_next(31)) >> 31);
    int bits, val;
    do { bits = lcg_next(31); val = bits % n; } while (bits - val + (n - 1) < 0);
    return val;
}

/* ---------------------------------------------------------------
 * CNB Sampling
 * --------------------------------------------------------------- */
static inline void permut_array(int *a, int len) {
    for (int i = len - 1; i > 0; --i) {
        int j = lcg_next_int(i + 1);
        int t = a[j]; a[j] = a[i]; a[i] = t;
    }
}
static inline int is_sorted(const int *a, int len) {
    for (int i = 1; i < len; ++i) if (a[i - 1] > a[i]) return 0;
    return 1;
}

static void cnb_sample(uint64_t *T_ns_out, uint64_t *Np_out) {
    uint64_t total = 0;
    uint64_t t0 = now_ns();
    for (int k = 0; k < CNB_M; ++k) {
        int work[CNB_N];
        memcpy(work, ARRAY01, sizeof(ARRAY01));
        while (!is_sorted(work, CNB_N)) { permut_array(work, CNB_N); total++; }
    }
    *T_ns_out = now_ns() - t0;
    *Np_out   = total;
}

static void extract_nibbles(uint64_t T_ns, uint64_t Np, uint8_t *y_cnb, uint8_t *y_nb) {
    uint64_t T_ticks = T_ns / CNB_TIME_SCALE;
    
    *y_cnb = (uint8_t)(T_ticks % CNB_R);
    *y_nb  = (uint8_t)(Np % CNB_R);
    
    if (g_reseed_enabled) {
        // Use the uniform tick counter for reseeding, not the quantized raw nanoseconds.
        lcg_seed = ((lcg_seed << 8) ^ (T_ticks & 0xFF)) & ((1ULL << 48) - 1);
    }
}

/* ---------------------------------------------------------------
 * Statistics
 * --------------------------------------------------------------- */
typedef struct { uint64_t n; double s1, s2; } stat_t;
static void   stat_add(stat_t *s, double x) { s->n++; s->s1 += x; s->s2 += x * x; }
static double stat_mean(const stat_t *s)    { return s->n ? s->s1 / s->n : 0; }
static double stat_var(const stat_t *s) {
    if (s->n < 2) return 0;
    double m = stat_mean(s);
    return (s->s2 - s->n * m * m) / (s->n - 1);
}
static double stat_cv(const stat_t *s) {
    double m = stat_mean(s);
    return m > 0 ? sqrt(stat_var(s)) / m : 0;
}

static double chi2_uniform(const uint64_t *h, int R, uint64_t n) {
    double E = (double)n / R, s = 0;
    for (int i = 0; i < R; ++i) { double d = (double)h[i] - E; s += d * d / E; }
    return s;
}

static double shannon_from_hist(const uint64_t *h, int R, uint64_t n) {
    uint64_t actual_sum = 0;
    for (int i = 0; i < R; ++i) actual_sum += h[i];
    if (actual_sum == 0) return 0.0;

    double H = 0.0, c = 0.0;
    const double LOG2 = log(2.0);
    for (int i = 0; i < R; ++i) {
        if (h[i] > 0) {
            double p = (double)h[i] / (double)actual_sum;
            double term = -p * (log(p) / LOG2);
            double y = term - c;
            double t = H + y;
            c = (t - H) - y;
            H = t;
        }
    }
    return H;
}

static double hmin_mcv(const uint64_t *h, int R, uint64_t n) {
    uint64_t m = 0;
    for (int i = 0; i < R; ++i) if (h[i] > m) m = h[i];
    return -log2((double)m / (double)n);
}

static double infer_rho(double hmin_nib, int R, int m) {
    double log2R = log2((double)R);
    if (hmin_nib >= log2R) return 0.0;
    double ratio = pow(2.0, log2R - hmin_nib) - 1.0;
    if (ratio <= 0) return 0.0;
    return pow(ratio / (R - 1), 1.0 / m);
}

/* ---------------------------------------------------------------
 * NIST SP 800-90B Health Monitoring
 * --------------------------------------------------------------- */
typedef struct {
    double  hmin;
    int     rct_cutoff;
    int     apt_cutoff;
    int     rct_last;
    int     rct_count;
    int     apt_hist[256];
    int     apt_count;
    uint64_t failures;
} health_t;

static void health_init(health_t *h, double hmin) {
    memset(h, 0, sizeof(*h));
    h->hmin = hmin;
    h->rct_last = -1;
    h->rct_count = 0;
    h->apt_count = 0;
    h->failures = 0;

    h->rct_cutoff = 1 + (int)ceil(ALPHA_LOG2 / hmin);

    double p = pow(2.0, -hmin);
    double mu = APT_WINDOW * p;
    double sigma = sqrt(APT_WINDOW * p * (1.0 - p));
    h->apt_cutoff = (int)(mu + 5.0 * sigma) + 1;
}

static int health_check(health_t *h, int sample) {
    if (sample == h->rct_last) {
        h->rct_count++;
        if (h->rct_count >= h->rct_cutoff) {
            h->failures++;
            return -1;
        }
    } else {
        h->rct_last = sample;
        h->rct_count = 1;
    }

    if (h->apt_count == 0) {
        memset(h->apt_hist, 0, sizeof(h->apt_hist));
    }
    h->apt_hist[sample]++;
    h->apt_count++;
    
    if (h->apt_hist[sample] >= h->apt_cutoff) {
        h->failures++;
        return -1;
    }

    if (h->apt_count >= APT_WINDOW) {
        h->apt_count = 0;
    }

    return 0;
}

/* ---------------------------------------------------------------
 * Collection
 * --------------------------------------------------------------- */
typedef struct {
    uint64_t hist_byte_cnb[BYTE_R];
    uint64_t hist_byte_nb [BYTE_R];
    uint64_t hist_nib_cnb [CNB_R];
    uint64_t hist_nib_nb  [CNB_R];
    uint64_t n_nibbles, n_bytes;
    stat_t   T_ns, Np;
    double   corr_xy_cnb, corr_xy_nb;
    uint64_t corr_count;
    
    double   avg_chi2_nib_cnb, avg_chi2_byte_cnb;
    double   avg_chi2_nib_nb,  avg_chi2_byte_nb;
    uint64_t health_failures;
} result_t;

static void run_collect(uint64_t nBytes, uint64_t seed, double target_hmin, result_t *r)
{
    memset(r, 0, sizeof(*r));
    lcg_seed = seed;

    health_t health;
    health_init(&health, target_hmin);

    uint8_t prev_byte_cnb = 0, prev_byte_nb = 0;

    uint64_t chunk_size = 1000000;
    uint64_t chunk_bytes = 0;
    uint64_t chunk_hist_byte_cnb[BYTE_R] = {0};
    uint64_t chunk_hist_byte_nb [BYTE_R] = {0};
    uint64_t chunk_hist_nib_cnb [CNB_R] = {0};
    uint64_t chunk_hist_nib_nb  [CNB_R] = {0};
    int num_chunks = 0;

    for (uint64_t i = 0; i < nBytes; ++i) {
        uint64_t T1, Np1, T2, Np2;
        uint8_t y_cnb1, y_nb1, y_cnb2, y_nb2;

        cnb_sample(&T1, &Np1);
        cnb_sample(&T2, &Np2);
        extract_nibbles(T1, Np1, &y_cnb1, &y_nb1);
        extract_nibbles(T2, Np2, &y_cnb2, &y_nb2);

        // --- NIST Health Test: 应用在均匀的物理熵源 (T_ticks & 0xFF) 上 ---
        uint64_t T1_ticks = T1 / CNB_TIME_SCALE;
        uint64_t T2_ticks = T2 / CNB_TIME_SCALE;
        uint8_t raw1 = (uint8_t)(T1_ticks & 0xFF);
        uint8_t raw2 = (uint8_t)(T2_ticks & 0xFF);

        if (health_check(&health, raw1) < 0) {
            printf("\n[HEALTH FAILURE] at sample %llu (nibble 1): RCT/APT triggered for raw sample %02X\n", 
                   (unsigned long long)i, raw1);
            r->health_failures = health.failures;
            break; 
        }
        if (health_check(&health, raw2) < 0) {
            printf("\n[HEALTH FAILURE] at sample %llu (nibble 2): RCT/APT triggered for raw sample %02X\n", 
                   (unsigned long long)i, raw2);
            r->health_failures = health.failures;
            break; 
        }

        uint8_t bc = (uint8_t)((y_cnb1 << 4) | y_cnb2);
        uint8_t bn = (uint8_t)((y_nb1  << 4) | y_nb2);

        r->hist_nib_cnb[y_cnb1]++;
        r->hist_nib_cnb[y_cnb2]++;
        r->hist_nib_nb [y_nb1]++;
        r->hist_nib_nb [y_nb2]++;
        r->hist_byte_cnb[bc]++;
        r->hist_byte_nb [bn]++;
        r->n_bytes++;
        r->n_nibbles += 2;

        chunk_hist_nib_cnb[y_cnb1]++;
        chunk_hist_nib_cnb[y_cnb2]++;
        chunk_hist_nib_nb [y_nb1]++;
        chunk_hist_nib_nb [y_nb2]++;
        chunk_hist_byte_cnb[bc]++;
        chunk_hist_byte_nb [bn]++;
        chunk_bytes++;

        stat_add(&r->T_ns, (double)T1);
        stat_add(&r->T_ns, (double)T2);
        stat_add(&r->Np, (double)Np1);
        stat_add(&r->Np, (double)Np2);

        if (r->n_bytes > 1) {
            r->corr_xy_cnb += (double)prev_byte_cnb * bc;
            r->corr_xy_nb  += (double)prev_byte_nb  * bn;
            r->corr_count++;
        }
        prev_byte_cnb = bc;
        prev_byte_nb  = bn;

        if (chunk_bytes == chunk_size) {
            r->avg_chi2_nib_cnb  += chi2_uniform(chunk_hist_nib_cnb,  CNB_R, chunk_bytes * 2);
            r->avg_chi2_nib_nb   += chi2_uniform(chunk_hist_nib_nb,   CNB_R, chunk_bytes * 2);
            r->avg_chi2_byte_cnb += chi2_uniform(chunk_hist_byte_cnb, BYTE_R, chunk_bytes);
            r->avg_chi2_byte_nb  += chi2_uniform(chunk_hist_byte_nb,  BYTE_R, chunk_bytes);

            memset(chunk_hist_nib_cnb,  0, sizeof(chunk_hist_nib_cnb));
            memset(chunk_hist_nib_nb,   0, sizeof(chunk_hist_nib_nb));
            memset(chunk_hist_byte_cnb, 0, sizeof(chunk_hist_byte_cnb));
            memset(chunk_hist_byte_nb,  0, sizeof(chunk_hist_byte_nb));

            chunk_bytes = 0;
            num_chunks++;
        }
    }

    if (chunk_bytes > 0) {
        r->avg_chi2_nib_cnb  += chi2_uniform(chunk_hist_nib_cnb,  CNB_R, chunk_bytes * 2);
        r->avg_chi2_nib_nb   += chi2_uniform(chunk_hist_nib_nb,   CNB_R, chunk_bytes * 2);
        r->avg_chi2_byte_cnb += chi2_uniform(chunk_hist_byte_cnb, BYTE_R, chunk_bytes);
        r->avg_chi2_byte_nb  += chi2_uniform(chunk_hist_byte_nb,  BYTE_R, chunk_bytes);
        num_chunks++;
    }

    if (num_chunks > 0) {
        r->avg_chi2_nib_cnb  /= num_chunks;
        r->avg_chi2_nib_nb   /= num_chunks;
        r->avg_chi2_byte_cnb /= num_chunks;
        r->avg_chi2_byte_nb  /= num_chunks;
    }
    
    r->health_failures = health.failures;
}

/* ---------------------------------------------------------------
 * Reporting & Main
 * --------------------------------------------------------------- */
static void report_stream(const char *tag,
                          const uint64_t *h_nib, uint64_t n_nib,
                          const uint64_t *h_byte, uint64_t n_byte,
                          double avg_chi2_nib, double avg_chi2_byte,
                          double corr_xy, uint64_t corr_n)
{
    if (n_byte == 0) {
        printf("\n--- %s --- (No output due to health failure)\n", tag);
        return;
    }

    double global_chi2_nib = chi2_uniform(h_nib, CNB_R, n_nib);
    double hmin_nib = hmin_mcv    (h_nib, CNB_R, n_nib);
    double sh_nib   = shannon_from_hist(h_nib, CNB_R, n_nib);

    double global_chi2_byte = chi2_uniform(h_byte, BYTE_R, n_byte);
    double sh    = shannon_from_hist(h_byte, BYTE_R, n_byte);
    double hmin  = hmin_mcv         (h_byte, BYTE_R, n_byte);

    double mean = 0, mean2 = 0;
    for (int i = 0; i < BYTE_R; ++i) {
        mean  += (double)i       * (double)h_byte[i];
        mean2 += (double)i * i   * (double)h_byte[i];
    }
    mean  /= (double)n_byte;
    mean2 /= (double)n_byte;
    double var  = mean2 - mean * mean;
    double corr = (corr_n > 1 && var > 0)
                ? (corr_xy / (double)corr_n - mean * mean) / var : 0;

    double rho = infer_rho(hmin_nib, CNB_R, CNB_M);

    printf("\n--- %s ---\n", tag);
    printf("  Nibble (R=%d, df=%d):\n", CNB_R, CNB_R - 1);
    printf("    Shannon = %10.7f  bits/nibble\n", sh_nib);
    printf("    chi^2   = %10.2f  (crit %6.2f)   %s  [Avg of 1MB blocks]\n",
           avg_chi2_nib, CHI2_CRIT_NIBBLE,
           avg_chi2_nib < CHI2_CRIT_NIBBLE ? "PASS" : "FAIL");
    printf("    (Global chi^2 = %.2f)\n", global_chi2_nib);
    printf("    H_min   = %10.4f  bits/nibble\n", hmin_nib);
    if (rho > 0)
        printf("    rho     = %10.4f  (inferred from H_min; Thm 4 with m=%d)\n", rho, CNB_M);

    printf("  Byte   (R=%d, df=%d):\n", BYTE_R, BYTE_R - 1);
    printf("    Shannon = %10.7f  bits/byte\n", sh);
    printf("    chi^2   = %10.2f  (crit %6.1f)   %s  [Avg of 1MB blocks]\n",
           avg_chi2_byte, CHI2_CRIT_BYTE,
           avg_chi2_byte < CHI2_CRIT_BYTE ? "PASS" : "FAIL");
    printf("    (Global chi^2 = %.2f)\n", global_chi2_byte);
    printf("    H_min   = %10.4f  bits/byte\n", hmin);
    printf("    Mean    = %10.4f  (ideal 127.5)\n", mean);
    printf("    Corr.   = %10.7f\n", corr);
}

static void report_all(const result_t *r, const char *mode)
{
    if (r->n_bytes == 0) return;

    double cvT  = stat_cv(&r->T_ns);
    double cvNp = stat_cv(&r->Np);
    double muNp = stat_mean(&r->Np);
    double ins  = cvT * cvT - cvNp * cvNp;
    double cvX  = ins > 0 ? sqrt(muNp * ins) : 0;

    printf("\n============================================================\n");
    printf(" %s   bytes: %llu   samples: %llu\n",
           mode, (unsigned long long)r->n_bytes, (unsigned long long)r->n_nibbles);
    printf("============================================================\n");
    printf("  E[Np] = %8.2f   CV_Np = %.4f  (theory 0.489)\n", muNp, cvNp);
    printf("  CV_T  = %8.4f   CV_X  = %.4f  (SUP diagnostic)\n", cvT, cvX);
    printf("  SUP   : CV_T >= CV_Np ... %s\n", cvT >= cvNp ? "PASS" : "FAIL");

    report_stream("Y_CNB  (physical entropy extraction)", 
                  r->hist_nib_cnb, r->n_nibbles, 
                  r->hist_byte_cnb, r->n_bytes,
                  r->avg_chi2_nib_cnb, r->avg_chi2_byte_cnb,
                  r->corr_xy_cnb, r->corr_count);

    report_stream("Y_NB   (combinatorial stability)", 
                  r->hist_nib_nb, r->n_nibbles, 
                  r->hist_byte_nb, r->n_bytes,
                  r->avg_chi2_nib_nb, r->avg_chi2_byte_nb,
                  r->corr_xy_nb, r->corr_count);
    
    printf("\n  Health Tests : RCT/APT Failures = %llu (monitored on raw T_ticks & 0xFF)\n", 
           (unsigned long long)r->health_failures);
}

static void printModularUniformity(int iterations, int R) {
    lcg_seed = DEFAULT_SEED;
    uint64_t *countNb = calloc(R, sizeof(uint64_t));
    uint64_t *countCnb = calloc(R, sizeof(uint64_t));

    printf("\nRunning %d samples for modular distributions (R=%d)...\n\n", iterations, R);

    for (int i = 0; i < iterations; i++) {
        uint64_t T, Np;
        cnb_sample(&T, &Np);
        uint64_t T_ticks = T / CNB_TIME_SCALE;
        int yNb = Np % R;
        int yCnb = T_ticks % R;
        countNb[yNb]++;
        countCnb[yCnb]++;
    }

    if (R <= 256) {
        printf("--- Modular Distributions R=%d ---\n", R);
        printf("Mod , Y_NB_probability , Y_CNB_probability\n");
        for (int i = 0; i < R; i++) {
            double pNb = (double)countNb[i] / iterations;
            double pCnb = (double)countCnb[i] / iterations;
            printf("%2d  , %.6f           , %.6f\n", i, pNb, pCnb);
        }
    }

    double expFreq = (double)iterations / R;
    double chi2Nb = 0, chi2Cnb = 0;
    for (int i = 0; i < R; i++) {
        chi2Nb  += pow(countNb[i] - expFreq, 2) / expFreq;
        chi2Cnb += pow(countCnb[i] - expFreq, 2) / expFreq;
    }

    double hminNb = hmin_mcv(countNb, R, iterations);
    double hminCnb = hmin_mcv(countCnb, R, iterations);
    double shNb = shannon_from_hist(countNb, R, iterations);
    double shCnb = shannon_from_hist(countCnb, R, iterations);

    double chi2Crit = 0;
    if (R == 16) chi2Crit = 30.58;
    else if (R == 32) chi2Crit = 52.19;
    else if (R == 64) chi2Crit = 92.01;
    else if (R == 256) chi2Crit = 307.6;
    else chi2Crit = (R - 1) + 2.33 * sqrt(2 * (R - 1));

    printf("\n=== Modular Statistics (R=%d) ===\n", R);
    printf("Y_NB  : chi^2 = %6.2f (crit %.2f)  |  H_min = %.6f bits  |  Shannon = %.6f bits\n", chi2Nb, chi2Crit, hminNb, shNb);
    printf("Y_CNB : chi^2 = %6.2f (crit %.2f)  |  H_min = %.6f bits  |  Shannon = %.6f bits\n", chi2Cnb, chi2Crit, hminCnb, shCnb);

    free(countNb);
    free(countCnb);
}

static void printEmpiricalDistributions(void) {
    int iterations = 1000000;
    lcg_seed = DEFAULT_SEED;

    uint64_t countNp[2048] = {0};
    uint64_t countT[4096] = {0};
    uint64_t sumNp = 0, sumNp2 = 0;
    uint64_t sumT = 0, sumT2 = 0;

    printf("Running %d samples for NB and CNB distributions...\n\n", iterations);

    for (int i = 0; i < iterations; i++) {
        uint64_t T, Np;
        cnb_sample(&T, &Np);
        uint64_t t = T / CNB_TIME_SCALE;

        if (Np < 2048) countNp[Np]++;
        if (t < 4096) countT[t]++;

        sumNp += Np; sumNp2 += Np * Np;
        sumT += t; sumT2 += t * t;
    }

    printf("--- Raw Permutation Count N_p (NB) ---\nN_p , probability\n");
    for (int i = 0; i < 2048; i++) {
        double prob = (double)countNp[i] / iterations;
        if (prob > 0.00001) printf("%d , %.6f\n", i, prob);
    }

    printf("\n--- Raw Elapsed Time T (CNB) ---\nT (ticks) , probability\n");
    for (int i = 0; i < 4096; i++) {
        double prob = (double)countT[i] / iterations;
        if (prob > 0.00001) printf("%d , %.6f\n", i, prob);
    }

    double meanNp = (double)sumNp / iterations;
    double varNp = ((double)sumNp2 / iterations) - (meanNp * meanNp);
    double cvNp = sqrt(varNp) / meanNp;

    double meanT = (double)sumT / iterations;
    double varT = ((double)sumT2 / iterations) - (meanT * meanT);
    double cvT = sqrt(varT) / meanT;

    printf("\n=== Moments ===\n");
    printf("N_p: Mean = %.4f, CV = %.4f (Theory: 96.0000, 0.4895)\n", meanNp, cvNp);
    printf("T  : Mean = %.4f, CV = %.4f\n", meanT, cvT);
}

static void usage(const char *p) {
    fprintf(stderr,
        "Usage: %s [options]\n"
        "  --mode N        0: Empirical Dist, 1: Modular Dist, 2: Stats/Health (default 2)\n"
        "  --R N           Modulus R for mode 1 (default 16)\n"
        "  --samples N     number of OUTPUT BYTES (default %llu)\n"
        "  --seed S        initial LCG seed (default %llu)\n"
        "  --hmin H        target min-entropy (bits/sample) for RCT/APT (default 7.0)\n"
        "  --reseed        physical reseeding ON (default)\n"
        "  --no-reseed     physical reseeding OFF\n"
        "  --help\n",
        p, (unsigned long long)DEFAULT_BYTES, (unsigned long long)DEFAULT_SEED);
}

int main(int argc, char **argv)
{
    int      mode        = -1;            
    int      modular_R   = CNB_R;         
    uint64_t nBytes      = DEFAULT_BYTES;
    uint64_t seed        = DEFAULT_SEED;
    double   target_hmin = 6.0;           

    for (int i = 1; i < argc; ++i) {
        if (i == 1 && argv[i][0] >= '0' && argv[i][0] <= '9') {
            mode = atoi(argv[i]);
        }
        else if ((!strcmp(argv[i], "--mode") || !strcmp(argv[i], "-m")) && i+1 < argc) {
            mode = atoi(argv[++i]);
        }
        else if ((!strcmp(argv[i], "--R") || !strcmp(argv[i], "-R")) && i+1 < argc) modular_R = atoi(argv[++i]);
        else if ((!strcmp(argv[i], "--samples") || !strcmp(argv[i], "-samples")) && i+1 < argc) nBytes = strtoull(argv[++i], 0, 0);
        else if ((!strcmp(argv[i], "--seed") || !strcmp(argv[i], "-seed")) && i+1 < argc) seed = strtoull(argv[++i], 0, 0);
        else if ((!strcmp(argv[i], "--hmin") || !strcmp(argv[i], "-hmin")) && i+1 < argc) target_hmin = strtod(argv[++i], 0);
        else if (!strcmp(argv[i], "--reseed"))    g_reseed_enabled = true;
        else if (!strcmp(argv[i], "--no-reseed")) g_reseed_enabled = false;
        else if (!strcmp(argv[i], "--help"))     { usage(argv[0]); return 0; }
    }

    if (mode == -1) {
        printf("Please select mode:\n");
        printf("  0: Empirical Distributions (NB & CNB)\n");
        printf("  1: Modular Distributions (R=16 or custom)\n");
        printf("  2: Statistics & Health Tests\n");
        printf("Enter mode (0/1/2, default 2): ");
        
        char input[16];
        if (fgets(input, sizeof(input), stdin)) {
            if (input[0] == '\n' || input[0] == '\0') {
                mode = 2;
            } else {
                mode = atoi(input);
            }
        } else {
            mode = 2; 
        }
    }

    if (mode == 0) {
        uint64_t start_ns = now_ns();
        printEmpiricalDistributions();
        uint64_t end_ns = now_ns();
        printf("\n--- Performance ---\n");
        printf("  Time elapsed: %.3f seconds\n", (end_ns - start_ns) / 1e9);
        return 0;
    } 
    else if (mode == 1) {
        uint64_t start_ns = now_ns();
        printModularUniformity((int)nBytes, modular_R); 
        uint64_t end_ns = now_ns();
        printf("\n--- Performance ---\n");
        printf("  Time elapsed: %.3f seconds\n", (end_ns - start_ns) / 1e9);
        return 0;
    }

    printf("\nCNB-RPSS with NIST Health Monitoring\n");
    printf("  Target H_min : %.2f bits/sample (RCT/APT triggers if exceeded)\n", target_hmin);
    printf("  Reseeding    : %s\n", g_reseed_enabled ? "enabled" : "disabled");
    printf("  Bytes        : %llu\n", (unsigned long long)nBytes);

    result_t r1;
    uint64_t start_time = now_ns();
    run_collect(nBytes, seed, target_hmin, &r1);
    uint64_t end_time = now_ns();
    double elapsed_sec = (end_time - start_time) / 1e9;
    
    double actual_bytes = (double)r1.n_bytes;
    double mb_per_sec = (actual_bytes / (1024.0 * 1024.0)) / elapsed_sec;

    report_all(&r1, g_reseed_enabled ? "With reseeding" : "Without reseeding");

    printf("\n--- Performance ---\n");
    printf("  Generated %llu bytes in %.3f seconds\n", 
           (unsigned long long)r1.n_bytes, elapsed_sec);
    if (elapsed_sec > 0) {
        printf("  Throughput: %.2f MB/s\n", mb_per_sec);
    }

    return 0;
}