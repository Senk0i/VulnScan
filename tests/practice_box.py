"""A tiny fake CTF web server on 127.0.0.1 for tests and demos:  py tests/practice_box.py [port]"""
from __future__ import annotations

import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOME = b"""<html><head><title>Practice Box</title><style>.flag{color:red}</style></head><body>Welcome
<!-- TODO: remove test account before launch -->
<a href="http://dev.practice.htb/">dev site</a></body></html>"""
PAGES = {
    "/robots.txt": b"User-agent: *\nDisallow: /secret\n",
    "/login.php": b"<form><input name=u><input type='password' name=p></form>",
    "/secret": b"nothing to see \x1b[31mhere flag{pr4ctice_b0x}",
    "/.git/HEAD": b"ref: refs/heads/main\n",
}


def make(port: int = 0, catch_all: bool = False, flaky: bool = False) -> ThreadingHTTPServer:
    """catch_all: answer 200 with the same page for every unknown path (a 'soft 404' site).
    flaky: drop the first request to every page, like an overloaded lab box."""
    dropped: set[str] = set()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if flaky and self.path not in dropped:
                dropped.add(self.path)
                return
            name = self.headers.get("Host", "").split(":")[0]
            if name != "practice.htb" and not catch_all:
                self.send_response(302)
                self.send_header("Location", "http://practice.htb/")
                self.end_headers()
                return
            body = HOME if self.path == "/" else None if catch_all else PAGES.get(self.path)
            code = 200
            if body is None:
                code, body = (200, HOME) if catch_all else (404, b"not found")
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    server = make(int(sys.argv[1]) if len(sys.argv) > 1 else 8099)
    print(f"practice box on http://127.0.0.1:{server.server_port}")
    server.serve_forever()
