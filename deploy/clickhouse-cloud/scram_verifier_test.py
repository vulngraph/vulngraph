import base64
import hashlib
import hmac
import os
import subprocess
import sys
import unittest

import scram_verifier

HERE = os.path.dirname(os.path.abspath(__file__))
# RFC 7677 section 3 example: user "user", password "pencil".
SALT = base64.b64decode("W22ZaJ0SNY7soEsUEjb6gQ==")
AUTH_MESSAGE = (
    b"n=user,r=rOprNGfwEbeRWgbNEkqO,"
    b"r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,"
    b"c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0"
)
CLIENT_PROOF = "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
SERVER_SIGNATURE = "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="


def parse(text):
    scheme, tail = text.split("$", 1)
    iteration_salt, keys = tail.split("$", 1)
    iterations, salt = iteration_salt.split(":", 1)
    stored, server = keys.split(":", 1)
    return scheme, int(iterations), base64.b64decode(salt), base64.b64decode(stored), base64.b64decode(server)


class ScramVerifierTest(unittest.TestCase):
    def test_rfc7677_vector(self):
        scheme, iterations, salt, stored_key, server_key = parse(scram_verifier.verifier(b"pencil", SALT))
        self.assertEqual(("SCRAM-SHA-256", 4096, SALT), (scheme, iterations, salt))
        # The RFC publishes the proof and the signature, which only the right
        # StoredKey and ServerKey reproduce.
        signature = hmac.new(stored_key, AUTH_MESSAGE, "sha256").digest()
        salted = hashlib.pbkdf2_hmac("sha256", b"pencil", SALT, 4096)
        client_key = hmac.new(salted, b"Client Key", "sha256").digest()
        proof = bytes(a ^ b for a, b in zip(client_key, signature))
        self.assertEqual(CLIENT_PROOF, base64.b64encode(proof).decode())
        self.assertEqual(hashlib.sha256(client_key).digest(), stored_key)
        server_signature = hmac.new(server_key, AUTH_MESSAGE, "sha256").digest()
        self.assertEqual(SERVER_SIGNATURE, base64.b64encode(server_signature).decode())

    def run_main(self, stdin):
        return subprocess.run([sys.executable, "-I", os.path.join(HERE, "scram_verifier.py")],
                              input=stdin, capture_output=True, check=False)

    def test_main_uses_a_random_salt_and_never_echoes_the_password(self):
        first, second = self.run_main(b"Vgsecret1234*Z9\n"), self.run_main(b"Vgsecret1234*Z9\n")
        self.assertEqual(0, first.returncode)
        self.assertTrue(first.stdout.startswith(b"SCRAM-SHA-256$4096:"))
        self.assertNotEqual(first.stdout, second.stdout)
        self.assertNotIn(b"Vgsecret1234", first.stdout + first.stderr)

    def test_main_rejects_what_the_scripts_reject(self):
        for stdin in (b"", b"\n", "pässword*abcdef".encode(), b"short*", b"abc*defghijklm\r\n", b"abc*defghi\x00jkl", b"abc*def ghijkl", b"abc*defghijkl\n\n"):
            self.assertNotEqual(0, self.run_main(stdin).returncode)


if __name__ == "__main__":
    unittest.main()
