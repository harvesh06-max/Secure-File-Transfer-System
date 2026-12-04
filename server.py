import socket
import hashlib
import json
import os
import base64


from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes

from crypto import decrypt_data
from auth import verify_auth_response
from crc import calculate_crc


HOST = "127.0.0.1"
PORT = 5000


def receive_exactly(sock, number_of_bytes):
    """Receive exactly the requested number of bytes."""

    data = b""

    while len(data) < number_of_bytes:

        chunk = sock.recv(
            number_of_bytes - len(data)
        )

        if not chunk:
            raise ConnectionError(
                "Connection closed unexpectedly."
            )

        data += chunk

    return data


def receive_line(sock):
    """Receive data until newline."""

    data = b""

    while b"\n" not in data:

        chunk = sock.recv(1)

        if not chunk:
            raise ConnectionError(
                "Connection closed unexpectedly."
            )

        data += chunk

    return data.decode().strip()


# =========================================
# Load users
# =========================================

with open("users.json", "r") as file:
    users = json.load(file)


# =========================================
# Load RSA private key
# =========================================

with open("server_private.pem", "rb") as file:

    private_key = serialization.load_pem_private_key(
        file.read(),
        password=None
    )


# =========================================
# Create server
# =========================================

server_socket = socket.socket(
    socket.AF_INET,
    socket.SOCK_STREAM
)

server_socket.bind((HOST, PORT))
server_socket.listen(1)

print(f"Server is listening on {HOST}:{PORT}")


# =========================================
# Accept client
# =========================================

client_socket, client_address = server_socket.accept()

print(f"Connected to: {client_address}")


# =========================================
# AUTHENTICATION
# =========================================

print("\n--- Authentication ---")


# Receive username
username = receive_line(client_socket)

print(f"Login attempt: {username}")


if username not in users:

    print("✗ Unknown username")

    client_socket.sendall(b"AUTH_FAILED")

    client_socket.close()
    server_socket.close()
    exit()


user = users[username]


# Get user's salt
salt = base64.b64decode(
    user["salt"]
)


# Generate random challenge
challenge = os.urandom(32)


# Send salt
client_socket.sendall(salt)


# Send challenge
client_socket.sendall(challenge)


print("Authentication challenge sent.")


# Receive HMAC response
received_response = receive_exactly(
    client_socket,
    64
).decode()


# Verify response
print("DEBUG username:", repr(username))
print("DEBUG salt length:", len(salt))
print("DEBUG challenge length:", len(challenge))
print("DEBUG response length:", len(received_response))
print(
    "DEBUG expected:",
    verify_auth_response(
        user["password_hash"],
        challenge,
        received_response
    )
)
if verify_auth_response(
    user["password_hash"],
    challenge,
    received_response
):

    print("✓ Authentication successful!")

    client_socket.sendall(b"AUTH_SUCCESS")

else:

    print("✗ Authentication failed!")

    client_socket.sendall(b"AUTH_FAILED")

    client_socket.close()
    server_socket.close()
    exit()


# =========================================
# RSA KEY EXCHANGE
# =========================================

print("\n--- RSA Key Exchange ---")


with open("server_public.pem", "rb") as file:

    public_key_data = file.read()


# Send public key size
client_socket.sendall(
    f"{len(public_key_data):08d}".encode()
)


# Send public key
client_socket.sendall(
    public_key_data
)

print("RSA public key sent.")


# Receive encrypted AES key
encrypted_aes_key = receive_exactly(
    client_socket,
    256
)

print("Encrypted AES key received.")


# Decrypt AES key
try:

    aes_key = private_key.decrypt(
        encrypted_aes_key,

        padding.OAEP(
            mgf=padding.MGF1(
                algorithm=hashes.SHA256()
            ),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    print("✓ AES session key recovered.")

except Exception:

    print("✗ Failed to recover AES key.")

    client_socket.close()
    server_socket.close()
    exit()


# =========================================
# FILE INFORMATION
# =========================================

print("\n--- File Transfer ---")


header = receive_line(client_socket)

file_name, encrypted_size = header.split("|")

encrypted_size = int(encrypted_size)


print(f"Receiving encrypted file: {file_name}")
print(f"Encrypted size: {encrypted_size} bytes")


# Receive nonce
nonce = receive_exactly(
    client_socket,
    12
)

print("Nonce received.")


# Tell client we're ready
client_socket.sendall(b"READY")


# =========================================
# RECEIVE ENCRYPTED FILE IN CRC CHUNKS
# =========================================

received_encrypted_data = b""

chunk_number = 0

MAX_RETRIES = 3


while len(received_encrypted_data) < encrypted_size:

    chunk_number += 1

    attempts = 0

    while attempts < MAX_RETRIES:

        attempts += 1


        # ---------------------------------
        # Receive chunk size
        # ---------------------------------

        chunk_size_data = receive_exactly(
            client_socket,
            4
        )

        chunk_size = int.from_bytes(
            chunk_size_data,
            byteorder="big"
        )


        # ---------------------------------
        # Receive chunk
        # ---------------------------------

        chunk = receive_exactly(
            client_socket,
            chunk_size
        )


        # ---------------------------------
        # Receive CRC
        # ---------------------------------

        received_crc_data = receive_exactly(
            client_socket,
            4
        )

        received_crc = int.from_bytes(
            received_crc_data,
            byteorder="big"
        )


        # ---------------------------------
        # Calculate CRC
        # ---------------------------------

        calculated_crc = calculate_crc(
            chunk
        )


        print(
            f"\nChunk {chunk_number}: "
            f"{chunk_size} bytes"
        )

        print(
            f"  Attempt: {attempts}"
        )

        print(
            f"  Received CRC: "
            f"{hex(received_crc)}"
        )

        print(
            f"  Calculated CRC: "
            f"{hex(calculated_crc)}"
        )


        # ---------------------------------
        # CRC CHECK
        # ---------------------------------

        if received_crc == calculated_crc:

            print(
                "  ✓ CRC valid"
            )

            client_socket.sendall(
                b"CRC_OK"
            )

            received_encrypted_data += chunk

            break


        else:

            print(
                "  ✗ CRC ERROR!"
            )

            if attempts < MAX_RETRIES:

                print(
                    "  ↻ Requesting retransmission..."
                )

                client_socket.sendall(
                    b"RETRY"
                )

            else:

                print(
                    "  ✗ Maximum retries exceeded."
                )

                client_socket.sendall(
                    b"CRC_FAILED"
                )

                client_socket.close()
                server_socket.close()
                exit()


print(
    "\n✓ All encrypted chunks "
    "received successfully."
)


encrypted_data = received_encrypted_data


# =========================================
# DECRYPT FILE
# =========================================

try:

    decrypted_data = decrypt_data(
        encrypted_data,
        aes_key,
        nonce
    )

    print("✓ AES-GCM decryption successful.")

except Exception:

    print("✗ File decryption failed.")

    client_socket.sendall(
        b"DECRYPT_FAILED"
    )

    client_socket.close()
    server_socket.close()
    exit()


# Save decrypted file
output_dir = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "received_files"
)

os.makedirs(output_dir, exist_ok=True)

output_file = os.path.join(
    output_dir,
    "received_" + file_name
)

with open(output_file, "wb") as file:

    file.write(decrypted_data)


print(
    f"Decrypted file saved as: {output_file}"
)


# =========================================
# SHA-256 VERIFICATION
# =========================================

client_hash = receive_exactly(
    client_socket,
    64
).decode()


print(
    f"Client SHA-256: {client_hash}"
)


server_hash = hashlib.sha256(
    decrypted_data
).hexdigest()


print(
    f"Server SHA-256: {server_hash}"
)


if client_hash == server_hash:

    print(
        "✓ Integrity verification successful!"
    )

    client_socket.sendall(
        b"HASH_OK"
    )

else:

    print(
        "✗ Integrity verification failed!"
    )

    client_socket.sendall(
        b"HASH_FAILED"
    )


# =========================================
# CLOSE
# =========================================

client_socket.close()
server_socket.close()