"""A tiny fake website for the lab: answers every request with the caller's IP.

It plays the role of `curl ifconfig.me` without leaving the machine, so the
Docker demo can show which address a website sees with and without the VPN.
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 80


class WhoAmI(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = f"{self.client_address[0]}\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        print(f"{self.client_address[0]} - {format % args}", flush=True)


if __name__ == "__main__":
    print(f"whoami site listening on port {PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), WhoAmI).serve_forever()
