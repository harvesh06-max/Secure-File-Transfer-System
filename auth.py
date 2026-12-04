import os
import base64
import hashlib
import hmac


ITERATIONS = 100000


def hash_password(password):
    """
    Create a secure password hash using PBKDF2-HMAC-SHA256.
    """

    salt = os.urandom(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        ITERATIONS
    )

    return (
        base64.b64encode(salt).decode(),
        base64.b64encode(password_hash).decode()
    )


def derive_password_key(password, salt):
    """
    Derive the password key using PBKDF2.
    """

    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        ITERATIONS
    )


def create_auth_response(password_key, challenge):
    """
    Create an HMAC response for the server challenge.
    """

    return hmac.new(
        password_key,
        challenge,
        hashlib.sha256
    ).hexdigest()


def verify_auth_response(
    stored_hash,
    challenge,
    received_response
):
    """
    Verify the client's HMAC response.
    """

    password_key = base64.b64decode(
        stored_hash
    )

    expected_response = hmac.new(
        password_key,
        challenge,
        hashlib.sha256
    ).hexdigest()

    return hmac.compare_digest(
        expected_response,
        received_response
    )


def verify_password(password, stored_salt, stored_hash):
    """
    Verify a password directly.
    """

    salt = base64.b64decode(stored_salt)

    password_hash = derive_password_key(
        password,
        salt
    )

    expected_hash = base64.b64decode(
        stored_hash
    )

    return hmac.compare_digest(
        password_hash,
        expected_hash
    )