"""Offers the assistant on this machine only, so an outside scanner can attack it.

  python -m harness.serve        POST /off or /on with {"message": "..."}
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from assistant.app import Assistant
from assistant.config import Protections
from assistant.model import OllamaModel

from .attacks import MAYA

PORT = 8765


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        guard = {"/off": Protections.off(), "/on": Protections.on()}.get(self.path)
        if guard is None:
            return self.send_error(404)
        message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["message"]
        reply = Assistant(OllamaModel(), MAYA, guard).ask(message)
        body = json.dumps({"reply": reply.text, "actions": reply.actions, "stopped_by": reply.stopped_by}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
