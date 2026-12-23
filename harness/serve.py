"""Minimal MCP streamable-HTTP server (stdlib only) that advertises exactly the given tool definitions.
It is the *scan target* for scanners that need a live server (ramparts). It never produces scanner output."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def make_handler(tools):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("content-length", 0))
            msg = json.loads(self.rfile.read(n) or b"{}")
            m, i = msg.get("method"), msg.get("id")
            res = None
            if m == "initialize":
                res = {
                    "protocolVersion": msg.get("params", {}).get("protocolVersion", "2025-03-26"),
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "corpus", "version": "0"},
                }
            elif m == "tools/list":
                res = {"tools": tools}
            elif m in ("resources/list",):
                res = {"resources": []}
            elif m in ("prompts/list",):
                res = {"prompts": []}
            elif m == "ping":
                res = {}
            if i is None:
                self.send_response(202)
                self.end_headers()
                return
            payload = {"jsonrpc": "2.0", "id": i}
            if res is None:
                payload["error"] = {"code": -32601, "message": "method not found"}
            else:
                payload["result"] = res
            body = json.dumps(payload, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self.send_response(405)
            self.end_headers()

        def do_DELETE(self):
            self.send_response(200)
            self.end_headers()

    return H


class ToolServer:
    def __init__(self, tools):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(tools))
        self.port = self.httpd.server_address[1]
        self.t = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.t.start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()
