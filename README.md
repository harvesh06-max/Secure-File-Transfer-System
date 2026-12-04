# Secure File Transfer System

A Python-based secure file transfer application with a Flask web interface and a TCP client-server backend. It demonstrates user authentication, encrypted file transfer, chunk-level error detection, retransmission, and final file-integrity verification.

> **Project scope:** This is an academic/local demonstration intended for testing on localhost, not deployment as a production file-transfer service.

## Features

- User authentication using PBKDF2-HMAC-SHA-256 and HMAC challenge-response.
- RSA-2048 with OAEP and SHA-256 to protect the AES session key.
- AES-256-GCM encryption for file data.
- Chunked transfer using 64 KiB (65,536-byte) chunks.
- CRC-32 checks for detecting accidental chunk corruption.
- Retransmission when a chunk fails its CRC check.
- SHA-256 comparison to verify the final received file.
- Flask-based browser interface.

## Technologies Used

- Python, Flask, HTML, CSS, TCP sockets
- PBKDF2-HMAC-SHA-256 and HMAC-SHA-256
- RSA-2048 / OAEP with SHA-256
- AES-256-GCM
- CRC-32 and SHA-256

## Project Structure

```text
Secure-File-Transfer-System/
├── auth.py                  # Password derivation and authentication
├── crypto.py                # AES-256-GCM encryption/decryption
├── crc.py                   # CRC-32 calculation
├── generate_rsa_key.py      # RSA key-pair generation
├── client.py                # Client-side authentication and transfer
├── server.py                # TCP receiver, validation and storage
├── web_name.py              # Flask web application
├── templates/
│   └── index.html
├── static/
│   └── style.css
├── received_files/           # Generated received files
├── web_uploads/              # Temporary uploads
├── screenshots/              # Optional screenshots
├── requirements.txt
├── .gitignore
└── README.md
```

Folder and file names should match your actual source code.

## Requirements

- Python 3.10 or later recommended
- pip
- A modern web browser

## Installation

1. Clone the repository:

   ```bash
   git clone https://github.com/<your-username>/<your-repository>.git
   cd <your-repository>
   ```

2. Create and activate a virtual environment.

   **Windows:**
   ```bash
   python -m venv .venv
   .venv\Scripts\activate
   ```

   **Linux/macOS:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

## Running the Project

The application uses a TCP server/client workflow with a Flask web interface.

1. Generate an RSA key pair if the required keys do not already exist:

   ```bash
   python generate_rsa_key.py
   ```

   Keep the private key local. Do not commit it to GitHub. Ensure the key filenames and paths match your source code.

2. In one terminal, start the TCP server:

   ```bash
   python server.py
   ```

3. In a second terminal, activate the same virtual environment and start Flask:

   ```bash
   python web_name.py
   ```

4. Open the local URL printed by Flask in your browser (commonly `http://127.0.0.1:5000`).

5. Authenticate, select a file, and start the transfer.

> If your code uses a different startup sequence, port, or key filename, follow the values configured in your source code.

## Transfer Workflow

1. Authenticate the user using the password-based challenge-response mechanism.
2. Use RSA-OAEP to protect a newly generated AES session key.
3. Encrypt the file using AES-256-GCM.
4. Split the encrypted data into 64 KiB chunks.
5. Calculate and verify CRC-32 for each chunk.
6. Request retransmission if a chunk fails the CRC check.
7. Reconstruct and decrypt the file on the server.
8. Compare SHA-256 hashes to verify the final file.
9. Save the successfully received file in `received_files/`.

## Testing

Development tests included:

- **Large text file:** Approximately 2.44 MB transferred in 38 chunks of 64 KiB, followed by successful hash verification.
- **Binary file:** A JPG image was transferred, decrypted, and checked using SHA-256.
- **CRC retry:** A deliberately corrupted chunk was detected and retransmission was exercised.

These are development test results; results may vary if the code or environment changes.

## Understanding the Integrity Checks

- **CRC-32:** Detects accidental corruption at the individual-chunk level and supports retransmission. It is not a cryptographic authentication mechanism.
- **SHA-256:** Creates a cryptographic hash used to compare the original and received files.
- **AES-256-GCM:** Encrypts file data and authenticates the encrypted data.
- **RSA-OAEP:** Protects the AES session key during key exchange.

## Security Notes and Limitations

- CRC-32 detects accidental errors; it does not protect against a malicious attacker.
- This project is an academic demonstration and should not be considered production-ready.
- Do not expose the Flask development server or TCP server directly to the public internet.
- Never commit private RSA keys, passwords, secret keys, real user data, or `.env` files.
- Production use would require additional protections, including authenticated server identity and trusted public-key distribution, hardened deployment, secure secret management, and a security review.

## Screenshots

Add screenshots of your running application to `screenshots/`, then embed them here. For example:

```markdown
![Web interface](screenshots/homepage.png)
![Successful transfer](screenshots/transfer_success.png)
![Integrity verification](screenshots/integrity_check.png)
```

## Future Enhancements

- Production-grade deployment and hardened network configuration.
- Certificate-based server identity verification and trusted key distribution.
- Multiple concurrent clients and transfer sessions.
- Transfer history, progress reporting, and improved error handling.
- Automated tests and continuous integration.

## License

Choose a license before making the repository public. If you want others to reuse and modify the project, the MIT License is one common option. Add the full license text in a `LICENSE` file.

---

**Developed as an academic project:** Secure File Transfer System.
