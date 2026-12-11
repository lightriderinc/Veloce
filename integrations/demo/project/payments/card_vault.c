/* Demo service: card vault key handling (quantum-vulnerable on purpose). */
#include <openssl/rsa.h>
#include <openssl/ec.h>

RSA *vault_key(void) {
    return RSA_generate_key(2048, 65537, NULL, NULL);   /* RSA-2048 */
}

EC_KEY *session_key(void) {
    return EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); /* secp256r1 */
}
