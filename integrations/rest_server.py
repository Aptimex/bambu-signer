#!/usr/bin/env python3
"""REST front end for a running `bambu-signer --serve-tcp` service.

Stdlib only. Run the signer service first, then:

    ./integrations/rest_server.py                       # http://127.0.0.1:8253
    ./integrations/rest_server.py --host 0.0.0.0 --port 8253 --signer 127.0.0.1:4253

Endpoints
---------
POST /sign[?format=signed|full|plain]
    Body: the JSON payload to sign (must contain a top-level "print" object).

    format=signed (default)  application/json: the signed frame exactly as the
                             printer receives it (signature in header.sign_string).
    format=full              application/json:
                               {"signature": "<base64>",
                                "normalized": "<exact signed bytes, as a string>",
                                "signed": {<signed frame, embedded verbatim>}}
                             `normalized` stays a string on purpose: it is the exact
                             byte sequence the signature covers, and parsing it into
                             an object would lose that.
    format=plain             text/plain: the signer's own NORMALIZED:/SIGNATURE:/SIGNED:
                             lines.

    Errors: 400 bad payload or format, 413 body too large, 502 malformed signer
    reply, 503 signer unreachable, 504 signing timed out. The body is
    {"error": "<reason>"} (or "error: <reason>" for format=plain).

GET /health
    200 {"status": "ok"} if the signer service accepts connections, else 503.

GET /certs
    application/x-pem-file: the certificate chain (leaf + intermediate + root)
    for the key the plugin signs with. Printers must be given this chain and the
    CRL in an app_cert_install command before they trust its signatures.

GET /crl
    application/x-pem-file: the CRL that goes with /certs.

    Both are read from --certs-dir (chain.pem and crl.pem); the Docker image
    fetches them at build time. 404 if the file is not there.
"""

import argparse
import json
import os
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MAX_BODY = 1 << 20          # 1 MiB
SIGNER_TIMEOUT = 20.0       # the service itself gives up after 15s
FORMATS = ("signed", "full", "plain")
# GET path -> file in --certs-dir.
CERT_FILES = {"/certs": "chain.pem", "/crl": "crl.pem"}


class SignerError(Exception):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status
        self.reason = reason


class SignerClient:
    """Speaks the --serve-tcp line protocol: one payload line in, lines until DONE out.

    The service handles one TCP connection at a time, so each request uses its own
    short-lived connection (holding one open would lock out other clients), and a
    lock keeps this process from queueing several connections at once.
    """

    def __init__(self, host, port):
        self.addr = (host, port)
        self.lock = threading.Lock()

    def _connect(self):
        try:
            return socket.create_connection(self.addr, timeout=SIGNER_TIMEOUT)
        except OSError as e:
            raise SignerError(503, f"cannot reach signer service at "
                                   f"{self.addr[0]}:{self.addr[1]}: {e}") from None

    def ping(self):
        self._connect().close()

    def sign(self, payload_line):
        fields = {}
        with self.lock, self._connect() as sock:
            try:
                sock.sendall(payload_line.encode("utf-8") + b"\n")
                with sock.makefile("rb") as f:
                    while True:
                        raw = f.readline()
                        if not raw:
                            raise SignerError(502, "signer closed the connection mid-response")
                        line = raw.decode("utf-8").rstrip("\r\n")
                        if line == "DONE":
                            break
                        key, sep, value = line.partition(": ")
                        if sep:
                            fields[key] = value
            except socket.timeout:
                raise SignerError(504, "timed out waiting for the signer service") from None
            except OSError as e:
                raise SignerError(503, f"signer connection failed: {e}") from None

        if "ERROR" in fields:
            reason = fields["ERROR"]
            raise SignerError(504 if "timed out" in reason else 400, reason)
        missing = [k for k in ("NORMALIZED", "SIGNATURE", "SIGNED") if k not in fields]
        if missing:
            raise SignerError(502, f"signer reply missing {', '.join(missing)}")
        return fields


def compact_payload(body):
    """Validate the request body and turn it into the single line the protocol needs."""
    try:
        obj = json.loads(body)
    except (UnicodeDecodeError, ValueError) as e:
        raise SignerError(400, f"body is not valid JSON: {e}") from None
    if not isinstance(obj, dict) or not isinstance(obj.get("print"), dict):
        raise SignerError(400, 'payload must be a JSON object with a top-level "print" object')
    # Safe to re-serialize: the plugin normalizes the payload itself before signing.
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


class Handler(BaseHTTPRequestHandler):
    server_version = "bambu-signer-rest/1"
    signer: SignerClient  # set in main()
    certs_dir: str        # set in main()

    def log_request(self, code="-", size="-"):
        # Successful health probes (e.g. the Docker HEALTHCHECK) would flood the log.
        if not (code == 200 and urlsplit(self.path).path == "/health"):
            super().log_request(code, size)

    def _send(self, status, body, ctype):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _error(self, status, reason, fmt="signed"):
        if fmt == "plain":
            self._send(status, f"error: {reason}\n", "text/plain; charset=utf-8")
        else:
            self._send(status, json.dumps({"error": reason}) + "\n", "application/json")

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in CERT_FILES:
            return self._send_cert_file(CERT_FILES[path])
        if path != "/health":
            return self._error(404, "not found")
        try:
            self.signer.ping()
        except SignerError as e:
            return self._error(e.status, e.reason)
        self._send(200, '{"status":"ok"}\n', "application/json")

    def _send_cert_file(self, name):
        # Read on every request: the files are small, and replacing them
        # then takes effect without a restart.
        try:
            with open(os.path.join(self.certs_dir, name), encoding="utf-8") as f:
                pem = f.read()
        except OSError:
            return self._error(404, f"{name} is not available on this signer")
        self._send(200, pem, "application/x-pem-file")

    def do_POST(self):
        url = urlsplit(self.path)
        if url.path != "/sign":
            return self._error(404, "not found")
        fmt = parse_qs(url.query).get("format", ["signed"])[-1]
        if fmt not in FORMATS:
            return self._error(400, f"format must be one of: {', '.join(FORMATS)}")

        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._error(411, "Content-Length required", fmt)
        if length > MAX_BODY:
            return self._error(413, f"body exceeds {MAX_BODY} bytes", fmt)
        body = self.rfile.read(length)

        try:
            result = self.signer.sign(compact_payload(body))
            if fmt == "full":
                # Validate before splicing the signed frame in verbatim.
                try:
                    json.loads(result["SIGNED"])
                except ValueError:
                    raise SignerError(502, "signer returned a malformed SIGNED frame") from None
        except SignerError as e:
            return self._error(e.status, e.reason, fmt)

        if fmt == "signed":
            self._send(200, result["SIGNED"] + "\n", "application/json")
        elif fmt == "full":
            self._send(200,
                       '{"signature":' + json.dumps(result["SIGNATURE"])
                       + ',"normalized":' + json.dumps(result["NORMALIZED"], ensure_ascii=False)
                       + ',"signed":' + result["SIGNED"] + "}\n",
                       "application/json")
        else:
            self._send(200,
                       f"NORMALIZED: {result['NORMALIZED']}\n"
                       f"SIGNATURE: {result['SIGNATURE']}\n"
                       f"SIGNED: {result['SIGNED']}\n",
                       "text/plain; charset=utf-8")


def parse_hostport(s):
    host, sep, port = s.rpartition(":")
    if not sep:
        return s, 4253
    return host or "127.0.0.1", int(port)


def main():
    ap = argparse.ArgumentParser(description="REST front end for bambu-signer --serve-tcp")
    ap.add_argument("--host", default=os.environ.get("REST_HOST", "127.0.0.1"),
                    help="address to listen on (default 127.0.0.1, env REST_HOST)")
    ap.add_argument("--port", type=int, default=int(os.environ.get("REST_PORT", "8253")),
                    help="port to listen on (default 8253, env REST_PORT)")
    ap.add_argument("--signer", default=os.environ.get("SIGNER_ADDR", "127.0.0.1:4253"),
                    help="host:port of the --serve-tcp service (default 127.0.0.1:4253, "
                         "env SIGNER_ADDR)")
    ap.add_argument("--certs-dir", default=os.environ.get("CERTS_DIR", "certs"),
                    help="directory holding chain.pem and crl.pem, served at GET /certs "
                         "and GET /crl (default ./certs, env CERTS_DIR)")
    args = ap.parse_args()

    Handler.signer = SignerClient(*parse_hostport(args.signer))
    Handler.certs_dir = args.certs_dir
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"bambu-signer REST listening on http://{args.host}:{args.port} "
          f"-> signer {args.signer}", file=sys.stderr)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
