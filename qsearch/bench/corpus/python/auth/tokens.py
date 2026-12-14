import jwt
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519
from cryptography.hazmat.primitives import hashes

KEY_BITS = 3072


def make_keys():
    signing = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)
    exchange = ec.generate_private_key(ec.SECP384R1())
    device = ed25519.Ed25519PrivateKey.generate()
    return signing, exchange, device


def issue(claims, key):
    return jwt.encode(claims, key, algorithm="RS256")


def fingerprint(data):
    digest = hashes.Hash(hashes.SHA1())
    digest.update(data)
    return digest.finalize()

# TODO: drop RSA once ML-DSA lands everywhere
