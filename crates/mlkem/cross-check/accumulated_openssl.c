/* Accumulated ML-KEM run (procedure of Go's crypto/mlkem TestAccumulated)
 * using OpenSSL's ML-KEM, as an independent cross-check of
 * latticegate-mlkem's tests/accumulated.rs. Not part of the Rust build.
 *
 * Build and run with OpenSSL 3.5 or later (seed key generation and the
 * "ikme" encapsulation parameter):
 *
 *   cc -O2 -I$OPENSSL/include accumulated_openssl.c -L$OPENSSL/lib -lcrypto -o acc
 *   ./acc 10000 768      # must print Go's published digest 8a518cc6...
 *   ./acc 10000 512
 *
 * Results recorded on 2026-12-04 with OpenSSL 3.6.5 (darwin/arm64):
 *
 *   ML-KEM-512   100      86b1b4703b8ffef6f7f3290c6dbce4ad954498a0673ded401a94828e8c519a59
 *   ML-KEM-512   10000    e0112db334d4240ca6feed5b0beab1318925edd4ff7d840c2ebe6d61971fc14c
 *   ML-KEM-512   1000000  a3e16deb5dc7fb037a72f0642975a220270bc2adc80718fb97f7de91c3caa6f1
 *   ML-KEM-768   100      1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415
 *   ML-KEM-768   10000    8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc
 *   ML-KEM-768   1000000  424bf8f0e8ae99b78d788a6e2e8e9cdaf9773fc0c08a6f433507cb559edfd0f0
 *   ML-KEM-1024  100      800018fec3e2723f73f1d657fe239b4d5d8782efaade297e8cd448e54cc2ac00
 *   ML-KEM-1024  10000    f1a3925c9cf8538bb104c56efb2f5ecb74cc3df25087460b73f6c873e96bcb6a
 *   ML-KEM-1024  1000000  2254e1f80327f405dd4c8c35ab3234c66c4b7b66360324b06caea551235ceab2
 *
 * Usage: acc N SET, with SET one of 512, 768, 1024. */
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "fail: %s line %d\n", #x, __LINE__); exit(1); } } while (0)

int main(int argc, char **argv) {
    long n = atol(argv[1]);
    char alg[32];
    snprintf(alg, sizeof alg, "ML-KEM-%s", argv[2]);
    size_t ct_len = strcmp(argv[2], "512") == 0 ? 768 : strcmp(argv[2], "768") == 0 ? 1088 : 1568;

    EVP_MD_CTX *s = EVP_MD_CTX_new(), *o = EVP_MD_CTX_new();
    const EVP_MD *shake = EVP_MD_fetch(NULL, "SHAKE128", NULL);
    CHECK(EVP_DigestInit_ex(s, shake, NULL) && EVP_DigestInit_ex(o, shake, NULL));
    /* s: SHAKE128("") read incrementally as a stream. */
    unsigned char seed[64], m[32], ct1[1568];

    for (long i = 0; i < n; i++) {
        CHECK(EVP_DigestSqueeze(s, seed, 64));

        EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
        CHECK(kctx && EVP_PKEY_keygen_init(kctx) > 0);
        OSSL_PARAM kp[] = {OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, seed, 64), OSSL_PARAM_END};
        CHECK(EVP_PKEY_CTX_set_params(kctx, kp) > 0);
        EVP_PKEY *key = NULL;
        CHECK(EVP_PKEY_keygen(kctx, &key) > 0);

        unsigned char ek[1568]; size_t ek_len = 0;
        CHECK(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, ek, sizeof ek, &ek_len));
        CHECK(EVP_DigestUpdate(o, ek, ek_len));

        CHECK(EVP_DigestSqueeze(s, m, 32));
        EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
        OSSL_PARAM ep[] = {OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, m, 32), OSSL_PARAM_END};
        CHECK(EVP_PKEY_encapsulate_init(ectx, ep) > 0);
        unsigned char ct[1568], k[32]; size_t ctl = sizeof ct, kl = sizeof k;
        CHECK(EVP_PKEY_encapsulate(ectx, ct, &ctl, k, &kl) > 0 && ctl == ct_len && kl == 32);
        CHECK(EVP_DigestUpdate(o, ct, ctl) && EVP_DigestUpdate(o, k, 32));

        EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
        CHECK(EVP_PKEY_decapsulate_init(dctx, NULL) > 0);
        unsigned char kk[32]; size_t kkl = sizeof kk;
        CHECK(EVP_PKEY_decapsulate(dctx, kk, &kkl, ct, ctl) > 0 && kkl == 32 && memcmp(kk, k, 32) == 0);
        kkl = sizeof kk;
        CHECK(EVP_DigestSqueeze(s, ct1, ct_len));
        CHECK(EVP_PKEY_decapsulate(dctx, kk, &kkl, ct1, ct_len) > 0 && kkl == 32);
        CHECK(EVP_DigestUpdate(o, kk, 32));

        EVP_PKEY_CTX_free(dctx); EVP_PKEY_CTX_free(ectx); EVP_PKEY_CTX_free(kctx); EVP_PKEY_free(key);
    }
    unsigned char digest[32];
    CHECK(EVP_DigestFinalXOF(o, digest, 32));
    printf("%s %ld ", alg, n);
    for (int i = 0; i < 32; i++) printf("%02x", digest[i]);
    printf("  (%s)\n", OpenSSL_version(OPENSSL_VERSION));
    return 0;
}
