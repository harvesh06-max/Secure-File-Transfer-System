import time
import socket
import os
import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes

from crypto import generate_key, encrypt_data
from auth import derive_password_key, create_auth_response
from crc import calculate_crc


HOST = "127.0.0.1"
PORT = 5000

def receive_exactly(sock, number_of_bytes):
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

file_path = os.environ.get(
    "SFT_FILE_PATH"
)

if not file_path:
    file_path = input(
        "\nEnter file path: "
    ).strip()


if not os.path.isfile(file_path):

    print(
        "✗ File does not exist."
    )

    exit()

CHUNK_SIZE = 64 * 1024
SIMULATE_ERROR = False


# =========================================
# USER LOGIN
# =========================================

print("=== Secure File Transfer ===")
print("\n--- Login ---")

username = os.environ.get(
    "SFT_USERNAME"
)

if username is None:
    username = input("Username: ")

password = os.environ.get(
    "SFT_PASSWORD"
)

if password is None:
    password = input("Password: ")

# =========================================
# READ FILE
# =========================================

with open(file_path, "rb") as file:
    original_data = file.read()


file_name = os.path.basename(file_path)

print(f"\nFile: {file_name}")
print(f"Original size: {len(original_data)} bytes")


# =========================================
# SHA-256
# =========================================

original_hash = hashlib.sha256(
    original_data
).hexdigest()

print(f"Original SHA-256: {original_hash}")


# =========================================
# CONNECT TO SERVER
# =========================================

client_socket = socket.socket(
    socket.AF_INET,
    socket.SOCK_STREAM
)

client_socket.connect(
    (HOST, PORT)
)

print("\nConnected to server.")


# =========================================
# AUTHENTICATION
# =========================================

print("\n--- Authentication ---")


# Send username
client_socket.sendall(
    f"{username}\n".encode()
)


# Receive salt
salt = receive_exactly(client_socket,16)


# Receive challenge
challenge = receive_exactly(client_socket,32)


print("Authentication challenge received.")


# Derive password key
password_key = derive_password_key(
    password,
    salt
)


# Create HMAC response
auth_response = create_auth_response(
    password_key,
    challenge
)


# Send authentication response
client_socket.sendall(
    auth_response.encode()
)


# Receive authentication result
auth_result = client_socket.recv(
    1024
).decode()


if auth_result != "AUTH_SUCCESS":

    print("✗ Authentication failed.")

    client_socket.close()
    exit()


print("✓ Authentication successful!")


# =========================================
# RSA KEY EXCHANGE
# =========================================

print("\n--- RSA Key Exchange ---")


# Receive public key size
public_key_size = int(
    client_socket.recv(8).decode()
)


# Receive public key
public_key_data = b""


while len(public_key_data) < public_key_size:

    chunk = client_socket.recv(
        public_key_size - len(public_key_data)
    )

    if not chunk:

        raise ConnectionError(
            "Connection closed while receiving "
            "public key."
        )

    public_key_data += chunk


print("RSA public key received.")


# Load public key
public_key = serialization.load_pem_public_key(
    public_key_data
)


# =========================================
# GENERATE AES SESSION KEY
# =========================================

aes_key = generate_key()

print("AES-256 session key generated.")


# Encrypt AES key using RSA
encrypted_aes_key = public_key.encrypt(

    aes_key,

    padding.OAEP(
        mgf=padding.MGF1(
            algorithm=hashes.SHA256()
        ),
        algorithm=hashes.SHA256(),
        label=None
    )
)


# Send encrypted AES key
client_socket.sendall(
    encrypted_aes_key
)

print("Encrypted AES session key sent.")


# =========================================
# AES-GCM ENCRYPT FILE
# =========================================

nonce, encrypted_data = encrypt_data(
    original_data,
    aes_key
)

print(
    f"Encrypted size: "
    f"{len(encrypted_data)} bytes"
)


# =========================================
# SEND FILE INFORMATION
# =========================================

header = (
    f"{file_name}|"
    f"{len(encrypted_data)}\n"
)

client_socket.sendall(
    header.encode()
)


# Send nonce
client_socket.sendall(
    nonce
)


# =========================================
# WAIT FOR SERVER
# =========================================

response = client_socket.recv(
    1024
).decode()


print("Server is ready.")
print("Starting encrypted file transfer...")

# =====================================
# SEND ENCRYPTED DATA WITH RETRY
# =====================================

MAX_RETRIES = 3

total_chunks = (
    len(encrypted_data) + CHUNK_SIZE - 1
) // CHUNK_SIZE

print(
    f"Sending {total_chunks} encrypted chunks..."
)

# =================================
# TRANSFER STATISTICS
# =================================

transfer_start = time.time()

transferred_bytes = 0

for chunk_number in range(total_chunks):

    start = chunk_number * CHUNK_SIZE
    end = start + CHUNK_SIZE

    original_chunk = encrypted_data[start:end]

    # Calculate CRC of the ORIGINAL chunk
    original_crc = calculate_crc(
        original_chunk
    )

    attempt = 0


    # =================================
    # RETRY LOOP
    # =================================

    while attempt < MAX_RETRIES:

        attempt += 1

        data_to_send = original_chunk


        # =============================
        # SIMULATE ERROR
        # =============================

        if (
            SIMULATE_ERROR
            and chunk_number == 1
            and attempt == 1
        ):

            print(
                "\n⚠ Simulating transmission "
                "error in chunk 2..."
            )

            corrupted_chunk = bytearray(
                original_chunk
            )

            corrupted_chunk[0] ^= 1

            data_to_send = bytes(
                corrupted_chunk
            )

            corrupted_crc = calculate_crc(
                data_to_send
            )

            print(
                f"   Original CRC: "
                f"{hex(original_crc)}"
            )

            print(
                f"   Corrupted CRC: "
                f"{hex(corrupted_crc)}"
            )


        # =============================
        # SEND CHUNK SIZE
        # =============================

        client_socket.sendall(
            len(data_to_send).to_bytes(
                4,
                byteorder="big"
            )
        )


        # =============================
        # SEND CHUNK DATA
        # =============================

        client_socket.sendall(
            data_to_send
        )


        # =============================
        # SEND ORIGINAL CRC
        # =============================

        client_socket.sendall(
            original_crc.to_bytes(
                4,
                byteorder="big"
            )
        )

        # =============================
        # WAIT FOR SERVER CRC RESULT
        # =============================

        response = client_socket.recv(
            1024
        ).decode()


        if response == "CRC_OK":

            # =============================
            # UPDATE TRANSFER STATISTICS
            # =============================

            transferred_bytes += len(
                original_chunk
            )

            elapsed_time = (
                time.time() - transfer_start
            )

            progress = (
                transferred_bytes
                / len(encrypted_data)
            ) * 100

            if elapsed_time > 0:
                speed = (
                    transferred_bytes
                    / elapsed_time
                )
            else:
                speed = 0


            # Convert bytes to MB
            transferred_mb = (
                transferred_bytes
                / (1024 * 1024)
            )

            total_mb = (
                len(encrypted_data)
                / (1024 * 1024)
            )

            speed_mb = (
                speed
                / (1024 * 1024)
            )


            # =============================
            # PROGRESS BAR
            # =============================

            bar_length = 30

            filled = int(
                bar_length
                * progress
                / 100
            )

            bar = (
                "█" * filled
                + "░" * (
                    bar_length - filled
                )
            )


            print(
                f"\rProgress: [{bar}] "
                f"{progress:6.2f}% "
                f"({chunk_number + 1}/"
                f"{total_chunks}) "
                f"{transferred_mb:.2f}/"
                f"{total_mb:.2f} MB "
                f"| {speed_mb:.2f} MB/s "
                f"| {elapsed_time:.2f}s",
                end="",
                flush=True
            )


            # Continue to next chunk
            break


        elif response == "RETRY":

            print(
                f"\n↻ Server requested "
                f"retransmission of chunk "
                f"{chunk_number + 1}."
            )

            # while loop continues
            # and sends the same chunk again


        else:

            print(
                f"\n✗ Unexpected server response: "
                f"{response}"
            )

            client_socket.close()
            exit()


    # =================================
    # CHECK RETRY LIMIT
    # =================================

    if attempt >= MAX_RETRIES:

        # If the final attempt was successful,
        # we should NOT treat it as failure.
        #
        # Therefore check whether the last
        # server response was CRC_OK.

        if response != "CRC_OK":

            print(
                f"✗ Chunk {chunk_number + 1} "
                f"failed after "
                f"{MAX_RETRIES} attempts."
            )

            client_socket.close()
            exit()


# =====================================
# ALL CHUNKS COMPLETE
# =====================================

print(
    "\n✓ All encrypted chunks "
    "sent successfully."
)


# =====================================
# SEND SHA-256 HASH
# =====================================

client_socket.sendall(
    original_hash.encode()
)

print(
    "SHA-256 hash sent."
)


# =====================================
# RECEIVE FINAL SERVER RESPONSE
# =====================================

status = client_socket.recv(
    1024
).decode()

print(
    f"Server response: {status}"
)
# =========================================
# CLOSE CONNECTION
# =========================================

client_socket.close()