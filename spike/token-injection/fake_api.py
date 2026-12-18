import http.server, json, sys
class H(http.server.BaseHTTPRequestHandler):
    def _log(self):
        n = int(self.headers.get('content-length') or 0); body = self.rfile.read(n) if n else b''
        hdrs = {k: v for k, v in self.headers.items() if k.lower() in ('authorization','x-api-key','anthropic-beta','anthropic-version','user-agent','host')}
        print(json.dumps({"method": self.command, "path": self.path, "headers": hdrs, "body_len": len(body)}), flush=True)
        self.send_response(401); self.send_header('content-type','application/json'); self.end_headers()
        self.wfile.write(b'{"type":"error","error":{"type":"authentication_error","message":"fake api"}}')
    do_GET = do_POST = do_HEAD = _log
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(('127.0.0.1', 18999), H).serve_forever()
