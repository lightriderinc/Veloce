import oqs


def handshake():
    kem = oqs.KeyEncapsulation("ML-KEM-768")
    signer = oqs.Signature("ML-DSA-65")
    return kem, signer
