/* Added in phase 2: legacy VPN tunnel (3DES and finite-field DH). */
#include <openssl/des.h>
#include <openssl/dh.h>

const EVP_CIPHER *tunnel_cipher(void) { return EVP_des_ede3_cbc(); }
int tunnel_kex(DH *dh) { return DH_generate_key(dh); }
