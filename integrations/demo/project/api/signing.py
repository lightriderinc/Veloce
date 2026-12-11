"""Demo API request signing (quantum-vulnerable on purpose)."""
from cryptography.hazmat.primitives.asymmetric import ec


def new_signing_key():
    return ec.generate_private_key(ec.SECP256R1())
