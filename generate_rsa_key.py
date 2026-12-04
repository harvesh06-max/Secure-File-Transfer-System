from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization


# Generate RSA private key
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)


# Save private key
with open("server_private.pem", "wb") as file:

    file.write(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
    )


# Get public key
public_key = private_key.public_key()


# Save public key
with open("server_public.pem", "wb") as file:

    file.write(
        public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )


print("RSA key pair generated successfully.")
print("Private key: server_private.pem")
print("Public key: server_public.pem")