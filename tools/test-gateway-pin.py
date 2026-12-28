"""Verify exact gateway pinning against a disposable loopback TLS server."""

import hashlib
import http.server
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading


class Gateway(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def handle_request(self):
        length = int(self.headers.get("Content-Length", 0))
        if length:
            self.rfile.read(length)
        if self.command == "POST":
            self.server.logins += 1
        self.send_response(403)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_POST = do_GET = handle_request


def main(executable):
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        pem = root / "gateway.pem"
        key = root / "key.pem"
        empty = root / "empty-ca"
        empty.mkdir()
        subprocess.run(
            ["openssl", "req", "-new", "-x509", "-nodes", "-days", "1",
             "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
             "-addext", "basicConstraints=critical,CA:TRUE", "-out", str(pem), "-keyout", str(key)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        approved = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.read_text())).hexdigest()
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Gateway)
        server.logins = 0
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pem, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def attempt(fingerprint, ca_file):
            server.logins = 0
            environment = {key: value for key, value in os.environ.items() if not key.lower().endswith("_proxy")}
            environment.update(SSL_CERT_FILE=str(ca_file), SSL_CERT_DIR=str(empty))
            result = subprocess.run(
                [executable, f"localhost:{server.server_port}", "--config=/dev/null", "--username=fixture",
                 "--password=fixture", "--set-routes=0", "--set-dns=0", f"--trusted-cert={fingerprint}"],
                capture_output=True, text=True, timeout=8, env=environment,
            )
            return server.logins, result.stdout + result.stderr

        try:
            wrong = "0" * 64
            logins, detail = attempt(wrong, pem)
            assert logins == 1, detail
            logins, detail = attempt(wrong, "/dev/null")
            assert logins == 0 and "certificate" in detail.lower(), detail
            logins, detail = attempt(approved, "/dev/null")
            assert logins == 1, detail
            print("PASS: an unapproved leaf is rejected even when a CA would otherwise trust it")
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    main(sys.argv[1])
