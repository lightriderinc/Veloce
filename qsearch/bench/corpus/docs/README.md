# Payments service

We removed RSA and MD5 from this service in 2024. Do not reintroduce DES or RC4.
Signing now uses ECDSA until ML-DSA is available.
