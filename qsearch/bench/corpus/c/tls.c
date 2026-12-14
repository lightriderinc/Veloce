#include <openssl/ssl.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/dh.h>

int setup(RSA *r, BIGNUM *e, DH *dh) {
    RSA_generate_key_ex(r, 2048, e, NULL);
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    DH_generate_key(dh);
    const EVP_CIPHER *c = EVP_des_ede3_cbc();
    return k != NULL && c != NULL;
}
