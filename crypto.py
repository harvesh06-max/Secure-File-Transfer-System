from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os


def generate_key():
    """
    Generate a new 256-bit AES key.
    """
    return AESGCM.generate_key(bit_length=256)


def encrypt_data(data, key):
    """
    Encrypt data using AES-GCM.
    """

    aes = AESGCM(key)

    # Generate a random 12-byte nonce
    nonce = os.urandom(12)

    # Encrypt data
    ciphertext = aes.encrypt(
        nonce,
        data,
        None
    )

    return nonce, ciphertext


def decrypt_data(ciphertext, key, nonce):
    """
    Decrypt AES-GCM encrypted data.
    """

    aes = AESGCM(key)

    plaintext = aes.decrypt(
        nonce,
        ciphertext,
        None
    )

    return plaintext