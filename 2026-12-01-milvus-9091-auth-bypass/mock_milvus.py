#!/usr/bin/env python3
"""Mock Milvus management server for the lab in this folder.

It imitates the management port (9091) behavior described in the
Remedio disclosure, with fictional data only, so the checker
(check_milvus_9091.py) can be run against a vulnerable and a patched
server on this machine. It is not Milvus, and it holds no real data.

Vulnerable mode:
  - GET /management/config/get returns a value for any key, with no
    authentication. Keys with an underscore slipped into a sensitive
    word (defaultRootPass_word, s_ecretAccessKey) return fictional
    secret values, imitating the normalization bypass.
  - GET /management/config/alter and /management/stop answer without
    authentication (405, method not allowed for GET), showing the
    routes are registered and unguarded. Nothing is actually changed
    or stopped; the mock keeps no state.

Patched mode:
  - Every /management/* request returns 401, imitating the fix in
    Milvus 2.6.25 and 3.0.3, where the management endpoints require
    authentication.

Usage:
    python3 mock_milvus.py --mode vulnerable --port 19091
    python3 mock_milvus.py --mode patched --port 19091
"""

import argparse
import json
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

FICTIONAL_VALUES = {
    "common.milvus.log.level": "info",
    "common.security.defaultRootPass_word": "FICTIONAL-ROOT-PASSWORD",
    "minio.s_ecretAccessKey": "FICTIONAL-MINIO-SECRET",
    "etcd.password": "FICTIONAL-ETCD-PASSWORD",
}

MODE = "vulnerable"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _unauthenticated(self):
        self._send_json(401, {"code": 2,
                              "message": "unauthenticated, please login first"})

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == "/healthz":
            self._send_json(200, {"status": "ok"})
            return

        if MODE == "patched" and path.startswith("/management/"):
            self._unauthenticated()
            return

        if path == "/management/config/get":
            keys = query.get("keys", [""])[0]
            values = {}
            for key in keys.split(","):
                key = key.strip()
                if not key:
                    continue
                values[key] = FICTIONAL_VALUES.get(key, "info")
            self._send_json(200, {"code": 0, "data": values})
            return

        if path == "/management/config/alter":
            self._send_json(405, {"code": 1,
                                  "message": "method not allowed, use POST"})
            return

        if path == "/management/stop":
            self._send_json(405, {"code": 1,
                                  "message": "method not allowed, use POST"})
            return

        self._send_json(404, {"code": 4, "message": "not found"})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if MODE == "patched" and parsed.path.startswith("/management/"):
            self._unauthenticated()
            return
        if parsed.path in ("/management/config/alter",
                           "/management/stop"):
            self._send_json(200, {"code": 0, "message": "ok (mock, no state changed)"})
            return
        self._send_json(404, {"code": 4, "message": "not found"})


def main():
    global MODE
    parser = argparse.ArgumentParser(description="Mock Milvus management port.")
    parser.add_argument("--mode", choices=["vulnerable", "patched"],
                        default="vulnerable")
    parser.add_argument("--port", type=int, default=19091)
    args = parser.parse_args()
    MODE = args.mode
    server = HTTPServer(("127.0.0.1", args.port), Handler)
    print("mock Milvus management port on 127.0.0.1:{} (mode: {})".format(
        args.port, MODE))
    print("fictional data only; press Ctrl-C to stop")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")


if __name__ == "__main__":
    main()
