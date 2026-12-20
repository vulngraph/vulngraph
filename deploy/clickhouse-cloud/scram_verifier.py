"""Prints a PostgreSQL SCRAM-SHA-256 password verifier for the password on stdin.

PostgreSQL stores a pre-hashed verifier as given, so `CREATE ROLE ... PASSWORD
'<verifier>'` never sends the cleartext password to the server or its logs.
Standard library only; the password is read from stdin, never from argv.
"""

import base64
import hashlib
import hmac
import os
import sys

ITERATIONS = 4096


def verifier(password, salt, iterations=ITERATIONS):
    """RFC 5802 / 7677: SCRAM-SHA-256$<iter>:<salt>$<StoredKey>:<ServerKey>."""
    salted = hashlib.pbkdf2_hmac("sha256", password, salt, iterations)
    client_key = hmac.new(salted, b"Client Key", "sha256").digest()
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.new(salted, b"Server Key", "sha256").digest()
    b64 = lambda raw: base64.b64encode(raw).decode("ascii")
    return "SCRAM-SHA-256$%d:%s$%s:%s" % (iterations, b64(salt), b64(stored_key), b64(server_key))


def main():
    password = sys.stdin.buffer.read().rstrip(b"\n")
    if not password or not password.isascii():
        sys.exit("scram_verifier: the password must be non-empty ASCII")
    print(verifier(password, os.urandom(16)))


if __name__ == "__main__":
    main()
