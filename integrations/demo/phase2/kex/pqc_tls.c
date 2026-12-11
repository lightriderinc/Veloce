/* Added in phase 2: post-quantum TLS 1.3 key exchange (ML-KEM hybrid). */
#include <openssl/ssl.h>

int enable_pqc(SSL_CTX *ctx) {
    /* ML-KEM-768 hybrid group */
    return SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");
}
