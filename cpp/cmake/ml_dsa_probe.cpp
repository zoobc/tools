// The probe of cmake/MlDsaCheck.cmake: exit 0 when the linked OpenSSL makes, signs and verifies as node_key.h needs.
// It prints the library's own version.
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <cstdio>
#include <cstring>

int main() {
    std::printf("%s", OpenSSL_version(OPENSSL_VERSION));
    // ACVP ML-DSA-keyGen-FIPS204, ML-DSA-44, tcId 1: the seed; the public key's first bytes are compared below.
    unsigned char seed[32] = {0x0B, 0x12, 0xFA, 0x1C, 0x4D, 0x28, 0xBC, 0x2E, 0xE2, 0x7D, 0x79, 0x73, 0xAE, 0x40, 0x09, 0x91,
                              0xB2, 0x6C, 0x7D, 0x97, 0x49, 0x7B, 0x4F, 0x4E, 0xEF, 0x66, 0xD2, 0xD9, 0x45, 0xBD, 0xD2, 0x2B};
    const unsigned char want[8] = {0x5B, 0x68, 0x2F, 0x2D, 0xD8, 0x98, 0x53, 0x91};
    EVP_PKEY_CTX* g = EVP_PKEY_CTX_new_from_name(nullptr, PROBE_ALGORITHM, nullptr);
    if (!g) return 1;
    EVP_PKEY* key = nullptr;
    OSSL_PARAM sp[] = {OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, seed, sizeof seed), OSSL_PARAM_construct_end()};
    if (EVP_PKEY_keygen_init(g) != 1 || EVP_PKEY_CTX_set_params(g, sp) != 1 || EVP_PKEY_generate(g, &key) != 1) return 2;
    unsigned char pub[1312];
    size_t pub_size = sizeof pub;
    if (EVP_PKEY_get_raw_public_key(key, pub, &pub_size) != 1 || pub_size != sizeof pub || std::memcmp(pub, want, sizeof want) != 0) return 3;
    char context[] = "ZBC-PROBE";
    int deterministic = 1;
    OSSL_PARAM p[] = {OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context, sizeof context - 1),
                      OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &deterministic), OSSL_PARAM_construct_end()};
    OSSL_PARAM vp[] = {p[0], OSSL_PARAM_construct_end()};
    EVP_SIGNATURE* algorithm = EVP_SIGNATURE_fetch(nullptr, PROBE_ALGORITHM, nullptr);
    const unsigned char message[] = "probe";
    unsigned char sig[2420];
    size_t sig_size = sizeof sig;
    EVP_PKEY_CTX* s = EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr);
    if (!algorithm || !s || EVP_PKEY_sign_message_init(s, algorithm, p) != 1 || EVP_PKEY_sign(s, sig, &sig_size, message, sizeof message) != 1) return 4;
    EVP_PKEY_CTX* v = EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr);
    if (sig_size != sizeof sig || !v || EVP_PKEY_verify_message_init(v, algorithm, vp) != 1 ||
        EVP_PKEY_verify(v, sig, sig_size, message, sizeof message) != 1) return 5;
    return 0;
}
