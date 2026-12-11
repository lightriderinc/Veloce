"""Added in phase 2: token signing with Ed25519."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def token_key():
    return Ed25519PrivateKey.generate()
