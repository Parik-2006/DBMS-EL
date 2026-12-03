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
    """127.0.0.1-only HTTP server on an ephemeral port.

    The outbound security policy (correctly) refuses loopback destinations, so
    collectors are pointed at the synthetic public host ``fixture.test`` and
    ``routed_to_fixture()`` installs a fake resolver (fixture.test -> a public
    address) plus a transport that delivers the pinned HTTP connection to this
    local server. Policy validation still runs unchanged. Only the HTTP transport
    is redirected: TLS inspection and reverse DNS open their own sockets and must
    be stubbed separately.
    """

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

    @property
    def port(self):
        return self.httpd.server_address[1]

    def routed_to_fixture(self):
        """Context manager: fixture.test resolves publicly; connections reach this server."""
        import contextlib
        from unittest import mock
        import urllib3
        from User.security import outbound

        port = self.port

        def make_pool(target, ip, connect_timeout, read_timeout):
            assert target.host == FIXTURE_HOST and ip == FIXTURE_PUBLIC_IP, (target.host, ip)
            return urllib3.HTTPConnectionPool(
                '127.0.0.1', port, timeout=urllib3.Timeout(connect=connect_timeout, read=read_timeout),
                retries=False, maxsize=1)

        @contextlib.contextmanager
        def _ctx():
            outbound.set_resolver(fixture_resolver)
            try:
                with mock.patch.object(outbound, '_make_pool', make_pool):
                    yield
            finally:
                outbound.set_resolver(None)
        return _ctx()


FIXTURE_HOST = 'fixture.test'
FIXTURE_URL = f'http://{FIXTURE_HOST}'
# Synthetic DNS answer. The HTTP transport (outbound._make_pool) is redirected to the
# local server; anything that opens its own socket (NetworkAnalyzer TLS inspection,
# reverse DNS) must be stubbed by the caller, or it would contact this address.
FIXTURE_PUBLIC_IP = '93.184.216.34'


def fixture_resolver(host, port):
    if host == FIXTURE_HOST:
        return [FIXTURE_PUBLIC_IP]
    raise OSError('NXDOMAIN (fixture resolver)')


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
