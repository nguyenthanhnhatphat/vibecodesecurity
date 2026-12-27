from __future__ import annotations

import functools
import http.server
import socketserver
from pathlib import Path

from .reporters import render_html


def serve_report_dashboard(target: Path, port: int = 8765, lang: str = "vi") -> int:
    """Serve a live local HTML security dashboard strictly bound to 127.0.0.1."""
    from .cli import run_scan

    result = run_scan(target, run_sca=False, write_context_draft=False)
    html_bytes = render_html(result, lang=lang).encode("utf-8")

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path in {"/", "/index.html"}:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_bytes)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline';")
                self.end_headers()
                self.wfile.write(html_bytes)
            else:
                self.send_error(404)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    host = "127.0.0.1"
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer((host, port), _Handler) as httpd:
        print(f"vibecodesecurity dashboard running at http://{host}:{port}/ (Ctrl+C to stop)")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nStopped dashboard.")
    return 0
