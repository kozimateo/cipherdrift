import hashlib
import random

from Crypto.Cipher import AES, DES
from cryptography.hazmat.primitives.asymmetric import ec, rsa

SECRET_KEY = "9f8a7c6d5e4b3a2918273645abcdef01"


def hash_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()


def reset_token():
    return str(random.randint(100000, 999999))  # token for password reset


def legacy_encrypt(data, key):
    iv = b"0000000000000000"
    return AES.new(key, AES.MODE_CBC, iv).encrypt(data)


def old_vault(data, key):
    return DES.new(key, DES.MODE_ECB).encrypt(data)


signing_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
device_key = ec.generate_private_key(ec.SECP256R1())
