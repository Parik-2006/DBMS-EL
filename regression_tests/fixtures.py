"""Controlled local fixtures. Nothing here contacts a real website."""
import threading
import time
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

BENIGN_PAGE = (b"<html><head><title>Fixture</title></head><body><h1>Welcome</h1>"
               b"<p>Plain test page.</p></body></html>")


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.startswith('/gzip'):
            import gzip
            body = gzip.compress(BENIGN_PAGE.replace(b'Welcome', b'Compressed Welcome') * 50)
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.send_header('Content-Encoding', 'gzip')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith('/drip'):
            # Sends headers, then one byte every 0.5 s: each read succeeds within the
            # per-read timeout, so only a total deadline can stop the download.
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            try:
                for _ in range(120):
                    self.wfile.write(b' ')
                    self.wfile.flush()
                    time.sleep(0.5)
            except OSError:
                pass
            return
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(BENIGN_PAGE)))
        self.end_headers()
        self.wfile.write(BENIGN_PAGE)


class LocalFixtureServer:
    """127.0.0.1-only HTTP server on an ephemeral port."""

    def __enter__(self):
        self.httpd = ThreadingHTTPServer(('127.0.0.1', 0), _Handler)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


def evidence_bundle(webpage='SUCCESS', network='SUCCESS', ti='SUCCESS', ai='NOT_RUN', ai_required=False):
    return {
        'webpage': {'status': webpage, 'indicators': [], 'findings': []},
        'network': {'status': network, 'network_findings': [], 'ip_resolution': {}, 'domain': 'fixture.test'},
        'visual': {'status': 'UNAVAILABLE', 'visual_findings': []},
        'threat_intelligence': {'status': ti, 'sources': {}, 'summary': {}},
        'prompt_injection': {'prompt_injection_detected': False},
        'ai_analysis': {'status': ai, 'ai_required': ai_required},
    }


class FakeCollection:
    """Minimal stand-in for a pymongo collection (records filters)."""

    def __init__(self, fail_with=None):
        self.docs = {}
        self.fail_with = fail_with
        self.filters = []

    def _key(self, flt):
        return (flt.get('tenant_id'), flt.get('scan_id'))

    def update_one(self, flt, update, upsert=False):
        if self.fail_with:
            raise self.fail_with
        self.filters.append(dict(flt))
        key = self._key(flt)
        created = key not in self.docs
        self.docs.setdefault(key, {'_id': f"oid-{len(self.docs) + 1}"}).update(update['$set'])

        class R:
            upserted_id = self.docs[key]['_id'] if created else None
        return R()

    def find_one(self, flt, projection=None):
        if self.fail_with:
            raise self.fail_with
        self.filters.append(dict(flt))
        doc = self.docs.get(self._key(flt))
        return dict(doc) if doc else None

    def delete_one(self, flt):
        self.docs.pop(self._key(flt), None)
