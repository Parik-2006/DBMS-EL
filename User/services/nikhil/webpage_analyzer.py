from bs4 import BeautifulSoup
import re
import time
from urllib.parse import urlparse, urljoin
import logging

from User.security import outbound
from User.security.redaction import redact_headers
from User.services.domain_normalization import _SCHEME_RE, registered_domain_for

logger = logging.getLogger(__name__)

class WebpageAnalyzer:
    """
    Service for safe webpage analysis and evidence collection.
    Produces EVIDENCE ONLY. Does not classify the URL independently.
    Strict safety constraints:
    - Connection timeout (3s) & read timeout (5s)
    - Response size limit (1MB)
    - Maximum 3 redirects
    - Content-Type verification
    - Zero JavaScript execution, zero file downloads execution
    """
    
    MAX_CONTENT_SIZE = 1024 * 1024  # 1MB
    TIMEOUT = (3.0, 5.0)  # (connect timeout, read timeout) per attempt
    MAX_REDIRECTS = 3
    # Wall-clock limit for one fetch attempt (all hops + body). A server trickling
    # bytes is cut off here; header/redirect evidence is kept and status is TIMEOUT.
    MAX_FETCH_SECONDS = 8.0
    # Wall-clock limit across all attempts (scheme fallback + one transient retry).
    # Must stay below FallbackOrchestrator.COLLECTOR_LIMITS['webpage'] (15 s).
    MAX_TOTAL_SECONDS = 12.0
    TRANSIENT_RETRY_DELAY = 0.5
    TRANSIENT_HTTP_STATUSES = frozenset({502, 503, 504})
    ACCESS_DENIED_STATUSES = frozenset({401, 403, 407, 429, 451})

    # An honest, non-browser User-Agent. Measured (see docs/FUNCTIONAL_RELIABILITY_REPORT.md):
    # a browser-claiming UA sent from a non-browser TLS client is tarpitted by some
    # WAFs (no response until the read timeout), so "the site blocks scanners" was
    # recorded as a misleading TIMEOUT. A declared scanner UA gets the site's real
    # answer (e.g. an immediate 403), which is reported as ACCESS_DENIED.
    USER_AGENT = "MaliciousBot-SecurityScanner/1.0 (URL security analysis)"

    # Known suspicious download extensions
    SUSPICIOUS_EXTENSIONS = (
        '.exe', '.scr', '.vbs', '.bat', '.cmd', '.msi', '.ps1', '.jar', '.apk', '.iso', '.dmg'
    )

    # Keywords for defacement detection
    DEFACEMENT_PATTERNS = [
        re.compile(r'\bhacked\s+by\b', re.IGNORECASE),
        re.compile(r'\bdefaced\s+by\b', re.IGNORECASE),
        re.compile(r'\bpwned\s+by\b', re.IGNORECASE),
        re.compile(r'\bgreetz\s+to\b', re.IGNORECASE),
        re.compile(r'\bwe\s+are\s+anonymous\b', re.IGNORECASE),
        re.compile(r'\bsecurity\s+down\b', re.IGNORECASE),
        re.compile(r'\byour\s+system\s+has\s+been\s+hacked\b', re.IGNORECASE)
    ]

    # Keywords for credential harvesting
    CREDENTIAL_HARVESTING_PATTERNS = [
        re.compile(r'\bconfirm\s+(?:your\s+)?password\b', re.IGNORECASE),
        re.compile(r'\bupdate\s+(?:your\s+)?account\s+details\b', re.IGNORECASE),
        re.compile(r'\bverify\s+(?:your\s+)?identity\b', re.IGNORECASE),
        re.compile(r'\baccount\s+suspended\b', re.IGNORECASE),
        re.compile(r'\benter\s+(?:your\s+)?credentials\b', re.IGNORECASE),
        re.compile(r'\blogin\s+to\s+verify\b', re.IGNORECASE),
        re.compile(r'\bunusual\s+sign-in\s+activity\b', re.IGNORECASE),
        re.compile(r'\bbank\s+account\s+verification\b', re.IGNORECASE),
        re.compile(r'\bsecurity\s+alert\b', re.IGNORECASE)
    ]

    # Failure categories (evidence["failure_category"]) -- what kind of problem
    # stopped collection. Distinguishes the target's own state from our side.
    FAILURE_NONEXISTENT_DOMAIN = "NONEXISTENT_DOMAIN"   # DNS NXDOMAIN / no address records
    FAILURE_DNS = "DNS_FAILURE"                         # resolver timeout / temporary failure
    FAILURE_UNREACHABLE = "UNREACHABLE"                 # TCP connect timed out on every address
    FAILURE_REFUSED = "CONNECTION_REFUSED"
    FAILURE_TLS_CERT = "TLS_CERTIFICATE_INVALID"
    FAILURE_TLS_HANDSHAKE = "TLS_HANDSHAKE_FAILED"
    FAILURE_SLOW = "RESPONSE_TIMEOUT"                   # connected, but no complete answer in time
    FAILURE_ACCESS_DENIED = "BLOCKED_BY_SITE"           # site answered 401/403/429/451...
    FAILURE_HTTP = "HTTP_ERROR"                         # 404 / 5xx
    FAILURE_POLICY = "POLICY_BLOCKED"                   # our SSRF policy refused the destination
    FAILURE_REDIRECTS = "TOO_MANY_REDIRECTS"
    FAILURE_APPLICATION = "APPLICATION_ERROR"           # bug / unexpected exception on our side

    @staticmethod
    def candidate_urls(url):
        """Fetch candidates for the submitted URL.

        Input with an explicit scheme is fetched exactly as given. Scheme-less input
        (``www.example.org``) is tried over HTTPS first, then HTTP -- the browser
        default. Measured: hosts such as rvce.edu.in filter port 80 entirely, so the
        old http-only guess turned a reachable site into a connect timeout.
        """
        raw = (url or '').strip()
        if _SCHEME_RE.match(raw):
            return [raw], False
        return ['https://' + raw, 'http://' + raw], True

    @staticmethod
    def _connect_level_failure(err):
        """No TCP connection was established: another scheme/port may still work."""
        return ((err.reason == 'timeout' and err.detail == 'connect_timeout') or
                (err.reason == 'connection_failed' and err.detail in ('connection_refused', 'connect_error')))

    @staticmethod
    def _transient_failure(err):
        """Failures worth one bounded retry on the same URL.

        A connect timeout is retried once: measured against badssl.com and others, a
        single SYN loss produced a 3 s connect timeout while the next attempt connected
        in <0.3 s. Read timeouts are not retried (the server answered TCP but is slow;
        a retry would only double the wait)."""
        if err.reason == 'timeout':
            return err.detail == 'connect_timeout'
        return err.reason == 'connection_failed' and err.detail not in ('connection_refused', 'no_address')

    @classmethod
    def analyze_webpage(cls, url):
        """
        Fetch and safely analyze a webpage URL.

        Every request goes through ``User.security.outbound.safe_request``:
        policy-validated, DNS-pinned connection, TLS verified against the
        hostname, each redirect validated independently (max 3), 1 MB cap.
        A policy rejection yields status ``BLOCKED`` (never treated as benign).

        Attempts are bounded by MAX_TOTAL_SECONDS: at most one scheme fallback for
        scheme-less input and one retry for a transient failure. Every attempt is
        recorded in ``fetch_attempts``.
        """
        candidates, scheme_inferred = cls.candidate_urls(url)
        target_url = candidates[0]
        evidence = cls._initialize_evidence_dict(url, target_url)
        evidence["scheme_inferred"] = scheme_inferred
        evidence["fetch_attempts"] = []
        evidence["failure_category"] = None

        headers = {
            "User-Agent": cls.USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Accept-Encoding": "gzip, deflate",
        }
        started = time.monotonic()
        response = None
        last_error = None
        queue = list(candidates)
        retried = False
        while queue:
            candidate = queue.pop(0)
            remaining = cls.MAX_TOTAL_SECONDS - (time.monotonic() - started)
            if remaining < 1.0:
                break
            attempt = {"url": candidate, "started_after_s": round(time.monotonic() - started, 2)}
            evidence["fetch_attempts"].append(attempt)
            evidence["final_url"] = candidate
            t0 = time.monotonic()
            try:
                response = outbound.safe_request(
                    candidate, method='GET', headers=headers,
                    max_bytes=cls.MAX_CONTENT_SIZE, max_redirects=cls.MAX_REDIRECTS,
                    connect_timeout=cls.TIMEOUT[0], read_timeout=cls.TIMEOUT[1],
                    total_timeout=min(cls.MAX_FETCH_SECONDS, remaining),
                )
                attempt.update(outcome=f"HTTP {response.status}", seconds=round(time.monotonic() - t0, 2),
                               peer_ip=response.peer_ip)
                if (response.status in cls.TRANSIENT_HTTP_STATUSES and not retried
                        and cls.MAX_TOTAL_SECONDS - (time.monotonic() - started) > 3.0):
                    retried = True
                    time.sleep(cls.TRANSIENT_RETRY_DELAY)
                    queue.insert(0, candidate)
                    continue
                target_url = candidate
                break
            except outbound.OutboundBlocked as blocked:
                attempt.update(outcome=f"blocked:{blocked.reason}", seconds=round(time.monotonic() - t0, 2))
                target_url = candidate
                history = list(getattr(blocked, 'history', []) or [])
                if history:
                    evidence["redirect_chain"] = history
                if blocked.reason == 'too_many_redirects':
                    evidence["status"] = "REDIRECT_ERROR"
                    evidence["failure_category"] = cls.FAILURE_REDIRECTS
                    evidence["error"] = f"Exceeded maximum redirect limit ({cls.MAX_REDIRECTS})"
                    evidence["indicators"].append("SUSPICIOUS_REDIRECT")
                else:
                    evidence["status"] = "BLOCKED"
                    evidence["failure_category"] = cls.FAILURE_POLICY
                    evidence["security_block"] = blocked.reason
                    evidence["error"] = f"Destination blocked by outbound security policy: {blocked.reason}"
                return evidence
            except outbound.OutboundError as err:
                attempt.update(outcome=f"{err.reason}:{err.detail}"[:120], seconds=round(time.monotonic() - t0, 2))
                if err.attempts:
                    attempt["connections"] = err.attempts
                last_error = err
                target_url = candidate
                if err.history:
                    evidence["redirect_chain"] = list(err.history)
                if cls._connect_level_failure(err) and queue:
                    continue  # next scheme (scheme-less input only)
                if (cls._transient_failure(err) and not retried and
                        cls.MAX_TOTAL_SECONDS - (time.monotonic() - started) > cls.TIMEOUT[0] + 1.0):
                    retried = True
                    time.sleep(cls.TRANSIENT_RETRY_DELAY)
                    queue.insert(0, candidate)
                    continue
                break
            except Exception as e:
                evidence["status"] = "ERROR"
                evidence["failure_category"] = cls.FAILURE_APPLICATION
                evidence["error"] = f"Unexpected analysis error: {type(e).__name__}"
                attempt.update(outcome=f"exception:{type(e).__name__}", seconds=round(time.monotonic() - t0, 2))
                logger.error("Webpage analysis error: %s", type(e).__name__)
                return evidence

        evidence["fetch_seconds"] = round(time.monotonic() - started, 2)
        if response is None:
            if last_error is None:
                evidence["status"] = "TIMEOUT"
                evidence["failure_category"] = cls.FAILURE_SLOW
                evidence["timeout_cause"] = "overall request deadline exceeded"
                evidence["error"] = "Webpage fetch timed out: overall request deadline exceeded"
            else:
                cls._record_fetch_failure(evidence, last_error, scheme_inferred)
            return evidence
        return cls._process_response(evidence, response, target_url)

    @classmethod
    def _record_fetch_failure(cls, evidence, err, scheme_inferred):
        tried = len(evidence.get("fetch_attempts") or [])
        suffix = " (tried HTTPS and HTTP)" if scheme_inferred and tried > 1 else ""
        if err.reason in ('timeout', 'dns_timeout'):
            evidence["status"] = "TIMEOUT"
            timeout_causes = {
                'dns_timeout': 'DNS resolution deadline exceeded',
                'connect_timeout': 'connection establishment deadline exceeded',
                'read_timeout': 'response read deadline exceeded',
                'socket_timeout': 'socket operation timed out',
                'overall request deadline exceeded': 'overall request deadline exceeded',
            }
            cause = ('DNS resolution deadline exceeded' if err.reason == 'dns_timeout' else
                     timeout_causes.get(err.detail, 'network request timed out'))
            evidence["timeout_cause"] = cause
            evidence["failure_category"] = (
                cls.FAILURE_DNS if err.reason == 'dns_timeout' else
                cls.FAILURE_UNREACHABLE if err.detail == 'connect_timeout' else cls.FAILURE_SLOW)
            if err.detail == 'connect_timeout':
                evidence["error"] = (f"Webpage fetch timed out: {cause} -- website unreachable "
                                     f"(no TCP connection on any tried address){suffix}")
            else:
                evidence["error"] = f"Webpage fetch timed out: {cause}{suffix}"
        elif err.reason == 'tls_error':
            evidence["status"] = "SSL_ERROR"
            evidence["tls_failure"] = err.detail
            if err.detail == 'certificate_verify_failed':
                evidence["failure_category"] = cls.FAILURE_TLS_CERT
                evidence["error"] = "TLS certificate verification failed (untrusted, expired or self-signed certificate)"
            elif err.detail == 'certificate_hostname_mismatch':
                evidence["failure_category"] = cls.FAILURE_TLS_CERT
                evidence["error"] = "TLS certificate does not match the requested hostname"
            else:
                evidence["failure_category"] = cls.FAILURE_TLS_HANDSHAKE
                alert = err.detail.split(':', 1)[1] if ':' in err.detail else ''
                evidence["error"] = ("TLS handshake failed" + (f" (server alert: {alert})" if alert else "")
                                     + " -- server-side TLS failure, not a certificate verdict")
            if evidence.get("redirect_chain"):
                evidence["error"] += f" at redirect target {evidence['final_url']}"
        elif err.reason == 'dns_resolution_failed':
            evidence["status"] = "FAILED"
            kind = (err.detail.rsplit(': ', 1)[-1] if ': ' in err.detail else '')
            if kind in ('nxdomain', 'no_address'):
                evidence["failure_category"] = cls.FAILURE_NONEXISTENT_DOMAIN
                evidence["error"] = ("Domain does not resolve: DNS reports no such host (NXDOMAIN)"
                                     if kind == 'nxdomain' else "Domain has no address records")
            else:
                evidence["failure_category"] = cls.FAILURE_DNS
                evidence["error"] = f"DNS resolution failed ({kind or 'resolver error'})"
            evidence["dns_failure"] = kind or 'resolver_error'
        elif err.reason == 'connection_failed':
            evidence["status"] = "FAILED"
            if err.detail == 'connection_refused':
                evidence["failure_category"] = cls.FAILURE_REFUSED
                evidence["error"] = f"Connection refused by the website{suffix}"
            else:
                evidence["failure_category"] = cls.FAILURE_UNREACHABLE
                evidence["error"] = f"Connection failed ({err.detail}){suffix}"
        else:
            evidence["status"] = "FAILED"
            evidence["failure_category"] = cls.FAILURE_APPLICATION
            evidence["error"] = f"HTTP Request Error: {err.reason}"

    @classmethod
    def _process_response(cls, evidence, response, target_url):
        evidence["final_url"] = response.url
        evidence["http_status"] = response.status
        lower_headers = {k.lower(): v for k, v in response.headers.items()}
        evidence["content_type"] = lower_headers.get('content-type', '')
        for sec_header in ['Strict-Transport-Security', 'Content-Security-Policy', 'X-Frame-Options', 'X-Content-Type-Options']:
            if sec_header.lower() in lower_headers:
                evidence["security_headers"][sec_header] = lower_headers[sec_header.lower()]
        # Cookies / authorization headers from the target are never persisted.
        evidence["response_headers"] = redact_headers(dict(response.headers))

        if response.history:
            evidence["redirect_chain"] = list(response.history)
            orig_domain = cls._extract_registered_domain(target_url)
            final_domain = cls._extract_registered_domain(response.url)
            if orig_domain and final_domain and orig_domain != final_domain:
                evidence["indicators"].append("SUSPICIOUS_REDIRECT")
                evidence["findings"].append(f"Redirect changed domain from {orig_domain} to {final_domain}")

        content_type_lower = evidence["content_type"].lower()
        if not any(t in content_type_lower for t in ['text/html', 'application/xhtml+xml', 'text/plain']):
            evidence["status"] = "SKIPPED"
            evidence["error"] = f"Unsupported non-HTML content type: {evidence['content_type']}"
            return evidence

        content_length = lower_headers.get('content-length')
        if content_length and content_length.isdigit() and int(content_length) > cls.MAX_CONTENT_SIZE:
            evidence["status"] = "SKIPPED"
            evidence["error"] = f"Content exceeds size limit: {content_length} bytes"
            return evidence

        if response.timed_out:
            evidence["findings"].append(
                f"Response body incomplete: not received within {cls.MAX_FETCH_SECONDS:.0f}s "
                f"({len(response.body)} bytes read)")
        elif response.truncated:
            evidence["findings"].append("Response truncated at 1MB limit")

        encoding = 'utf-8'
        match = re.search(r'charset=([\w.-]+)', content_type_lower)
        if match:
            encoding = match.group(1)
        try:
            html_text = response.body.decode(encoding, errors='replace')
        except LookupError:
            html_text = response.body.decode('utf-8', errors='replace')

        cls._parse_html_content(html_text, evidence, base_url=response.url)
        if response.timed_out:
            # Partial content is kept as evidence, but the collection is incomplete.
            evidence["status"] = "TIMEOUT"
            evidence["failure_category"] = cls.FAILURE_SLOW
            evidence["content_partial"] = True
            evidence["error"] = (f"Response body not received within {cls.MAX_FETCH_SECONDS:.0f}s "
                                 f"({len(response.body)} bytes read)")
        elif response.status in cls.ACCESS_DENIED_STATUSES:
            # The site refused the request (WAF / bot protection / auth). The body is
            # the site's block page, not the page that was asked for: it is kept as
            # evidence but must never count as a clean, benign page.
            evidence["status"] = "ACCESS_DENIED"
            evidence["failure_category"] = cls.FAILURE_ACCESS_DENIED
            evidence["error"] = f"Website refused the request (HTTP {response.status})"
        elif response.status >= 400:
            evidence["status"] = "HTTP_ERROR"
            evidence["failure_category"] = cls.FAILURE_HTTP
            evidence["error"] = f"Website returned HTTP {response.status}"
        else:
            evidence["status"] = "SUCCESS"
        return evidence

    @classmethod
    def analyze_html_fixture(cls, html_content, base_url="http://example.com"):
        """
        Analyze an HTML string directly for local offline testing and fixtures.
        
        Args:
            html_content: str or bytes HTML markup
            base_url: str simulated base URL
            
        Returns:
            dict: Structured webpage evidence
        """
        if isinstance(html_content, bytes):
            html_content = html_content.decode('utf-8', errors='replace')
            
        evidence = cls._initialize_evidence_dict(base_url, base_url)
        evidence["http_status"] = 200
        evidence["content_type"] = "text/html"
        cls._parse_html_content(html_content, evidence, base_url=base_url)
        evidence["status"] = "SUCCESS"
        return evidence

    @classmethod
    def _initialize_evidence_dict(cls, original_url, target_url):
        return {
            "status": "PENDING",
            "original_url": original_url,
            "final_url": target_url,
            "http_status": None,
            "content_type": "",
            "security_headers": {},
            "response_headers": {},
            "redirect_chain": [],
            "title": "",
            "visible_text": "",
            "metadata": {},
            "forms": [],
            "links": [],
            "iframes": [],
            "script_references": [],
            "hidden_elements": [],
            "suspicious_downloads": [],
            "indicators": [],
            "findings": [],
            "page_structure": {
                "num_tags": 0,
                "num_scripts": 0,
                "num_forms": 0,
                "num_links": 0,
                "num_inputs": 0,
                "num_images": 0
            },
            "security_block": None,
            "error": None,
            "timestamp": time.time()
        }

    @classmethod
    def _parse_html_content(cls, html_text, evidence, base_url):
        """Parse DOM and extract indicators without executing anything"""
        soup = BeautifulSoup(html_text, 'html.parser')
        
        # Structure counts
        tags = soup.find_all()
        evidence["page_structure"]["num_tags"] = len(tags)
        evidence["page_structure"]["num_scripts"] = len(soup.find_all("script"))
        evidence["page_structure"]["num_forms"] = len(soup.find_all("form"))
        evidence["page_structure"]["num_links"] = len(soup.find_all("a"))
        evidence["page_structure"]["num_inputs"] = len(soup.find_all("input"))
        evidence["page_structure"]["num_images"] = len(soup.find_all("img"))

        # Title
        if soup.title and soup.title.string:
            evidence["title"] = soup.title.string.strip()

        # Metadata
        for meta in soup.find_all("meta"):
            name = meta.get("name") or meta.get("property") or meta.get("http-equiv")
            content = meta.get("content")
            if name and content:
                evidence["metadata"][str(name).strip()] = str(content).strip()

        # Hidden elements detection (display:none, visibility:hidden, hidden attribute)
        for el in soup.find_all(attrs={"style": True}):
            style = el.get("style", "").lower()
            if "display:none" in style or "display: none" in style or "visibility:hidden" in style or "visibility: hidden" in style or "opacity:0" in style or "opacity: 0" in style:
                text_content = el.get_text(strip=True)[:100]
                evidence["hidden_elements"].append({
                    "tag": el.name,
                    "snippet": text_content,
                    "style": style
                })
        for el in soup.find_all(attrs={"hidden": True}):
            evidence["hidden_elements"].append({
                "tag": el.name,
                "snippet": el.get_text(strip=True)[:100],
                "attribute": "hidden"
            })
        if evidence["hidden_elements"]:
            evidence["indicators"].append("HIDDEN_CONTENT")
            evidence["findings"].append(f"Found {len(evidence['hidden_elements'])} hidden elements in page")

        # Forms analysis
        base_domain = cls._extract_registered_domain(base_url)
        for form in soup.find_all("form"):
            form_action = form.get("action", "")
            form_method = form.get("method", "GET").upper()
            absolute_action = urljoin(base_url, form_action) if form_action else base_url
            action_domain = cls._extract_registered_domain(absolute_action)

            inputs = []
            has_password = False
            for inp in form.find_all("input"):
                inp_type = inp.get("type", "text").lower()
                inp_name = inp.get("name", "")
                inputs.append({"name": inp_name, "type": inp_type})
                if inp_type == "password":
                    has_password = True

            is_cross_domain = False
            if action_domain and base_domain and action_domain != base_domain:
                is_cross_domain = True

            form_info = {
                "action": form_action,
                "absolute_action": absolute_action,
                "method": form_method,
                "inputs": inputs,
                "has_password": has_password,
                "is_cross_domain": is_cross_domain
            }
            evidence["forms"].append(form_info)

            if has_password:
                if "PASSWORD_FORM" not in evidence["indicators"]:
                    evidence["indicators"].append("PASSWORD_FORM")
                    evidence["findings"].append("Form with password input detected")

            if is_cross_domain:
                if "CROSS_DOMAIN_FORM" not in evidence["indicators"]:
                    evidence["indicators"].append("CROSS_DOMAIN_FORM")
                    evidence["findings"].append(f"Cross-domain form submission detected: target {action_domain} vs host {base_domain}")

        # Links and Suspicious Downloads
        for a_tag in soup.find_all("a", href=True):
            href = a_tag["href"].strip()
            if not href or href.startswith(('#', 'javascript:')):
                continue
            abs_href = urljoin(base_url, href)
            evidence["links"].append(abs_href)
            
            # Check suspicious downloads
            parsed_href = urlparse(abs_href)
            path_lower = parsed_href.path.lower()
            if any(path_lower.endswith(ext) for ext in cls.SUSPICIOUS_EXTENSIONS):
                evidence["suspicious_downloads"].append(abs_href)
                if "SUSPICIOUS_DOWNLOAD" not in evidence["indicators"]:
                    evidence["indicators"].append("SUSPICIOUS_DOWNLOAD")
                    evidence["findings"].append(f"Suspicious download link detected: {path_lower}")

        # Iframes
        for iframe in soup.find_all("iframe"):
            src = iframe.get("src", "")
            evidence["iframes"].append(src)
            # Check hidden iframe
            style = iframe.get("style", "").lower()
            width = iframe.get("width", "")
            height = iframe.get("height", "")
            if width in ['0', '1'] or height in ['0', '1'] or 'display:none' in style or 'visibility:hidden' in style:
                if "SUSPICIOUS_IFRAME" not in evidence["indicators"]:
                    evidence["indicators"].append("SUSPICIOUS_IFRAME")
                    evidence["findings"].append("Hidden zero-size iframe detected")

        # Script References
        for script in soup.find_all("script"):
            src = script.get("src", "")
            if src:
                evidence["script_references"].append({"type": "external", "src": src})
            else:
                script_text = script.string or ""
                if "eval(" in script_text or "document.write(unescape(" in script_text or "fromCharCode" in script_text:
                    if "SUSPICIOUS_SCRIPT" not in evidence["indicators"]:
                        evidence["indicators"].append("SUSPICIOUS_SCRIPT")
                        evidence["findings"].append("Obfuscated or eval JavaScript pattern detected")

        # Extract Clean Visible Text
        for el in soup(["script", "style", "noscript", "svg", "header", "footer"]):
            el.decompose()
        raw_text = soup.get_text(separator=' ')
        clean_text = ' '.join(raw_text.split())
        evidence["visible_text"] = clean_text[:5000]

        # Check Defacement keywords in text
        for pat in cls.DEFACEMENT_PATTERNS:
            if pat.search(clean_text):
                if "DEFACEMENT_TEXT" not in evidence["indicators"]:
                    evidence["indicators"].append("DEFACEMENT_TEXT")
                    evidence["findings"].append(f"Defacement indicator keyword detected: '{pat.pattern}'")
                break

        # Check Credential Harvesting keywords in text
        for pat in cls.CREDENTIAL_HARVESTING_PATTERNS:
            if pat.search(clean_text):
                if "CREDENTIAL_HARVESTING_TEXT" not in evidence["indicators"]:
                    evidence["indicators"].append("CREDENTIAL_HARVESTING_TEXT")
                    evidence["findings"].append(f"Credential harvesting keyword detected: '{pat.pattern}'")
                break

    @staticmethod
    def _extract_registered_domain(url_str):
        try:
            return registered_domain_for(url_str)
        except Exception:
            return ""
