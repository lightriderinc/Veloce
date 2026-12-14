import hashlib
import logging
from Crypto.Cipher import DES, ARC4

log = logging.getLogger(__name__)


def cache_key(path):
    return hashlib.md5(path.encode()).hexdigest()


def old_decrypt(key, blob):
    return DES.new(key, DES.MODE_ECB).decrypt(blob)


def stream(key, blob):
    return ARC4.new(key).encrypt(blob)


def warn():
    log.info("RC4 support was removed in 2.0")
