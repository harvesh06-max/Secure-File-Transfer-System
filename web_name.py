from flask import Flask, render_template, request, jsonify
from werkzeug.utils import secure_filename

import os
import sys
import uuid
import socket
import subprocess
import time


# =========================================
# FLASK CONFIGURATION
# =========================================

app = Flask(__name__)

BASE_DIR = os.path.dirname(
    os.path.abspath(__file__)
)

UPLOAD_DIR = os.path.join(
    BASE_DIR,
    "web_uploads"
)

os.makedirs(
    UPLOAD_DIR,
    exist_ok=True
)

HOST = "127.0.0.1"
SERVER_PORT = 5000


# =========================================
# HOME PAGE
# =========================================

@app.route("/")
def home():

    return render_template(
        "index.html"
    )

# =========================================
# START SECURE TCP SERVER
# =========================================

def start_secure_server():

    server_path = os.path.join(
        BASE_DIR,
        "server.py"
    )

    process = subprocess.Popen(
        [
            sys.executable,
            "-u",
            server_path
        ],
        cwd=BASE_DIR,
        stdout=None,
        stderr=None,
    )

    # Give the TCP server time to bind
    # to port 5000 before client.py connects.
    time.sleep(1)

    # Check whether the server died immediately.
    if process.poll() is not None:

        raise RuntimeError(
            "Secure TCP server stopped unexpectedly."
        )

    return process


# =========================================
# RUN SECURE CLIENT
# =========================================

def run_secure_client(file_path, username, password):

    client_path = os.path.join(BASE_DIR, "client.py")

    env = os.environ.copy()

    env["SFT_FILE_PATH"] = file_path
    env["SFT_USERNAME"] = username
    env["SFT_PASSWORD"] = password
    env["PYTHONIOENCODING"] = "utf-8"

    result = subprocess.run(
        [
            sys.executable,
            "-u",
            client_path
        ],
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        cwd=BASE_DIR,
        timeout=3600,
        env=env
    )

    return result

    env = os.environ.copy()

    env["PYTHONIOENCODING"] = "utf-8"

    result = subprocess.run(
        [
            sys.executable,
            "-u",
            client_path
        ],
        input=(
            f"{file_path}\n"
            f"{username}\n"
            f"{password}\n"
        ),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        cwd=BASE_DIR,
        timeout=3600,
        env=env
    )

    return result


# =========================================
# FILE TRANSFER API
# =========================================

@app.route(
    "/transfer",
    methods=["POST"]
)
def transfer():

    server_process = None
    saved_file = None

    try:

        # -------------------------------
        # GET FORM DATA
        # -------------------------------

        username = request.form.get(
            "username",
            ""
        ).strip()

        password = request.form.get(
            "password",
            ""
        ).strip()
        print("WEB USERNAME:", repr(username))
        print("WEB PASSWORD LENGTH:", len(password))

        uploaded_file = request.files.get(
            "file"
        )


        # -------------------------------
        # VALIDATE LOGIN
        # -------------------------------

        if not username:

            return jsonify({
                "success": False,
                "error": "Username is required."
            }), 400


        if not password:

            return jsonify({
                "success": False,
                "error": "Password is required."
            }), 400


        # -------------------------------
        # VALIDATE FILE
        # -------------------------------

        if uploaded_file is None:

            return jsonify({
                "success": False,
                "error": "No file was selected."
            }), 400


        if uploaded_file.filename == "":

            return jsonify({
                "success": False,
                "error": "No file was selected."
            }), 400


        # -------------------------------
        # SECURE FILE NAME
        # -------------------------------

        original_filename = secure_filename(
            uploaded_file.filename
        )

        if not original_filename:

            return jsonify({
                "success": False,
                "error": "Invalid file name."
            }), 400


        # -------------------------------
        # UNIQUE TEMPORARY FILE
        # -------------------------------

        unique_name = (
            uuid.uuid4().hex
            + "_"
            + original_filename
        )

        saved_file = os.path.join(
            UPLOAD_DIR,
            unique_name
        )


        uploaded_file.save(
            saved_file
        )


        # -------------------------------
        # START TCP SERVER
        # -------------------------------

        server_process = start_secure_server()


        # -------------------------------
        # RUN EXISTING SECURE CLIENT
        # -------------------------------

        result = run_secure_client(
            saved_file,
            username,
            password
        )


        output = (
            result.stdout
            + "\n"
            + result.stderr
        )


        # -------------------------------
        # DETERMINE RESULT
        # -------------------------------

        success = (
            result.returncode == 0
            and "HASH_OK" in output
        )


        return jsonify({

            "success": success,

            "file_name": original_filename,

            "message": (
                "File transferred securely."
                if success
                else "File transfer failed."
            ),

            "output": output

        })


    except subprocess.TimeoutExpired:

        return jsonify({

            "success": False,

            "error":
                "File transfer timed out."

        }), 500


    except Exception as error:

        return jsonify({

            "success": False,

            "error": str(error)

        }), 500


    finally:

        # -------------------------------
        # STOP TCP SERVER
        # -------------------------------

        if server_process is not None:

            try:

                server_process.wait(
                    timeout=3
                )

            except subprocess.TimeoutExpired:

                try:
                    server_process.kill()
                except Exception:
                    pass


        # -------------------------------
        # DELETE TEMPORARY UPLOAD
        # -------------------------------

        if saved_file:

            try:

                if os.path.exists(
                    saved_file
                ):

                    os.remove(
                        saved_file
                    )

            except Exception:

                pass


# =========================================
# START FLASK
# =========================================

if __name__ == "__main__":

    print()
    print("=" * 55)
    print("       SECURE FILE TRANSFER WEB APP")
    print("=" * 55)
    print()
    print(
        "Web interface:"
    )
    print(
        "http://127.0.0.1:8000"
    )
    print()
    print(
        "TCP server will be started"
    )
    print(
        "automatically for each transfer."
    )
    print()

    app.run(
        host="127.0.0.1",
        port=8000,
        debug=False
    )