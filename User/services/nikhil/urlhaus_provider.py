"""
URLhaus Community API Provider for Nikhil Fallback.
Free-only threat intelligence for malware URL and host distribution lookup (abuse.ch).
"""
import os
import logging
import requests
from User.services.nikhil import provider_http
from urllib.parse import urlparse
from User.services.nikhil.free_only_guard import FreeOnlyGuard

logger = logging.getLogger(__name__)

URLHAUS_URL_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"
URLHAUS_HOST_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/host/"
DEFAULT_TIMEOUT = 5.0


class URLhausProvider:
    """
    Queries the official abuse.ch URLhaus Community API for malware distribution URLs and hosts.
    Free under fair-use principles.
    """

    def __init__(self, api_key=None, timeout=DEFAULT_TIMEOUT):
        # Allow fallback to THREATFOX_API_KEY as both are abuse.ch Auth-Keys
        if api_key is not None:
            self.api_key = api_key
        else:
            self.api_key = os.environ.get("URLHAUS_API_KEY") or os.environ.get("THREATFOX_API_KEY")
        self.timeout = timeout
        self._query_cache = {}

    def is_enabled(self) -> bool:
        """Check if URLhaus is configured and allowed."""
        allowed, msg = FreeOnlyGuard.is_provider_allowed("urlhaus")
        if not allowed:
            logger.warning(f"URLhaus provider blocked by FreeOnlyGuard: {msg}")
            return False
        return bool(self.api_key and self.api_key.strip())

    def lookup_url(self, target_url: str) -> dict:
        """
        Check if target URL is known in URLhaus as malware distribution infrastructure.

        Args:
            target_url: str full URL

        Returns:
            dict normalized result
        """
        if not target_url or not isinstance(target_url, str):
            return self._format_result("ERROR", target_url, "Invalid URL provided")

        target_url = target_url.strip()
        cache_key = f"url:{target_url}"
        if cache_key in self._query_cache:
            return self._query_cache[cache_key]

        allowed, msg = FreeOnlyGuard.is_provider_allowed("urlhaus")
        if not allowed:
            res = self._format_result("CONFIGURATION_BLOCKED", target_url, "URLhaus blocked by FreeOnlyGuard",
                                      query_scope="url")
            self._query_cache[cache_key] = res
            return res

        if not self.api_key or not self.api_key.strip():
            res = self._format_result("UNAVAILABLE", target_url, "URLhaus API key not configured",
                                      query_scope="url")
            self._query_cache[cache_key] = res
            return res

        headers = {
            "Auth-Key": self.api_key.strip(),
            "User-Agent": "MaliciousBot-SecondaryAnalysis/1.0"
        }
        data = {"url": target_url}

        try:
            response = provider_http.request(
                'POST', URLHAUS_URL_ENDPOINT, provider='URLhaus',
                headers=headers,
                data=data,
                timeout=self.timeout
            )
            res = self._parse_response(response, target_url, is_url_query=True)
            self._query_cache[cache_key] = res
            return res

        except requests.exceptions.Timeout:
            logger.warning("URLhaus URL request timed out (%ss)", self.timeout)
            res = self._format_result("TIMEOUT", target_url, f"URLhaus request timed out after {self.timeout}s",
                                      query_scope="url")
            self._query_cache[cache_key] = res
            return res
        except requests.exceptions.RequestException as e:
            logger.warning(f"URLhaus URL request network error: {e}")
            res = self._format_result("UNAVAILABLE", target_url, f"URLhaus network unavailable: {type(e).__name__}",
                                      query_scope="url")
            self._query_cache[cache_key] = res
            return res
        except Exception as e:
            logger.error(f"URLhaus URL request unexpected error: {e}")
            res = self._format_result("ERROR", target_url, f"URLhaus unexpected error: {str(e)}",
                                      query_scope="url")
            self._query_cache[cache_key] = res
            return res

    def lookup_host(self, host: str) -> dict:
        """
        Check if host/domain is known in URLhaus as malware distribution host.

        Args:
            host: str domain or IP

        Returns:
            dict normalized result
        """
        if not host or not isinstance(host, str):
            return self._format_result("ERROR", host, "Invalid host provided")

        host = host.strip()
        cache_key = f"host:{host}"
        if cache_key in self._query_cache:
            return self._query_cache[cache_key]

        allowed, msg = FreeOnlyGuard.is_provider_allowed("urlhaus")
        if not allowed:
            res = self._format_result("CONFIGURATION_BLOCKED", host, "URLhaus blocked by FreeOnlyGuard",
                                      query_scope="host")
            self._query_cache[cache_key] = res
            return res

        if not self.api_key or not self.api_key.strip():
            res = self._format_result("UNAVAILABLE", host, "URLhaus API key not configured", query_scope="host")
            self._query_cache[cache_key] = res
            return res

        headers = {
            "Auth-Key": self.api_key.strip(),
            "User-Agent": "MaliciousBot-SecondaryAnalysis/1.0"
        }
        data = {"host": host}

        try:
            response = provider_http.request(
                'POST', URLHAUS_HOST_ENDPOINT, provider='URLhaus',
                headers=headers,
                data=data,
                timeout=self.timeout
            )
            res = self._parse_response(response, host, is_url_query=False)
            self._query_cache[cache_key] = res
            return res

        except requests.exceptions.Timeout:
            logger.warning(f"URLhaus host request timed out ({self.timeout}s) for '{host}'")
            res = self._format_result("TIMEOUT", host, f"URLhaus host query timed out after {self.timeout}s",
                                      query_scope="host")
            self._query_cache[cache_key] = res
            return res
        except requests.exceptions.RequestException as e:
            logger.warning(f"URLhaus host request network error: {e}")
            res = self._format_result("UNAVAILABLE", host, f"URLhaus network unavailable: {type(e).__name__}",
                                      query_scope="host")
            self._query_cache[cache_key] = res
            return res
        except Exception as e:
            logger.error(f"URLhaus host request unexpected error: {e}")
            res = self._format_result("ERROR", host, f"URLhaus host query error: {str(e)}", query_scope="host")
            self._query_cache[cache_key] = res
            return res

    @staticmethod
    def _url_identity(value):
        """Normalize only URL components that are case-insensitive for exact IOC comparison."""
        if not isinstance(value, str) or not value.strip():
            return None
        try:
            parsed = urlparse(value.strip())
            if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
                return None
            host = parsed.hostname.lower()
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            netloc = host
            if parsed.port is not None:
                netloc += f":{parsed.port}"
            # An empty path and "/" address the same resource (RFC 3986 section 6.2.3).
            return parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _url_record(data):
        """Keep URLhaus record provenance without copying payload data into evidence."""
        fields = ("id", "url", "host", "url_status", "date_added", "threat", "reporter",
                  "tags", "urlhaus_reference")
        return {field: data.get(field) for field in fields if field in data}

    @classmethod
    def _host_url_records(cls, values):
        if not isinstance(values, list):
            return []
        return [cls._url_record(item) for item in values[:20] if isinstance(item, dict)]

    def _parse_response(self, response, query_term: str, is_url_query: bool) -> dict:
        query_scope = "url" if is_url_query else "host"
        if response.status_code == 429:
            logger.warning("URLhaus API rate limit reached (HTTP 429)")
            return self._format_result("RATE_LIMITED", query_term, "URLhaus API rate limited (HTTP 429)",
                                       query_scope=query_scope)

        if response.status_code in (401, 403):
            logger.warning("URLhaus API authentication failure")
            return self._format_result("AUTH_ERROR", query_term, "URLhaus authentication failed (invalid key)",
                                       query_scope=query_scope)

        if response.status_code >= 500:
            logger.warning(f"URLhaus server error: HTTP {response.status_code}")
            return self._format_result("UNAVAILABLE", query_term,
                                       f"URLhaus server unavailable (HTTP {response.status_code})",
                                       query_scope=query_scope)

        try:
            data = response.json()
        except Exception as e:
            logger.warning(f"URLhaus malformed JSON: {e}")
            return self._format_result("ERROR", query_term, "Malformed JSON from URLhaus", query_scope=query_scope)

        query_status = data.get("query_status")

        if query_status == "ok":
            if is_url_query:
                reported_url = data.get("url")
                exact_match = self._url_identity(reported_url) == self._url_identity(query_term)
                if not exact_match:
                    mismatch = self._format_result(
                        "ERROR", query_term,
                        "URLhaus returned query_status=ok without an exact URL record match",
                        query_scope="url", query_status=query_status)
                    mismatch["reported_url"] = reported_url
                    return mismatch

                record = self._url_record(data)
                return {
                    **self._format_result(
                        "SUCCESS", query_term,
                        "Exact URL record found in URLhaus",
                        query_scope="url", query_status=query_status),
                    "hits": 1,
                    "url_match_exact": True,
                    "matched_url": reported_url,
                    "record": record,
                    "threat": data.get("threat"),
                    "url_status": data.get("url_status"),
                    "tags": data.get("tags") or [],
                    "date_added": data.get("date_added"),
                    "urlhaus_reference": data.get("urlhaus_reference"),
                    "reporter": data.get("reporter"),
                    "payload_count": len(data.get("payloads") or []),
                }

            urls = self._host_url_records(data.get("urls"))
            response_host = data.get("host")
            if not isinstance(response_host, str) or response_host.rstrip(".").lower() != query_term.rstrip(".").lower():
                mismatch = self._format_result(
                    "ERROR", query_term,
                    "URLhaus returned host query_status=ok without an exact host record match",
                    query_scope="host", query_status=query_status)
                mismatch["reported_host"] = response_host
                return mismatch
            try:
                url_count = int(data.get("url_count") or len(urls))
            except (TypeError, ValueError):
                url_count = len(urls)
            hit_count = len(urls) if urls else (1 if url_count > 0 else 0)
            return {
                **self._format_result(
                    "SUCCESS", query_term,
                    "URLhaus has URL records associated with this exact host",
                    query_scope="host", query_status=query_status),
                "hits": hit_count,
                "url_match_exact": False,
                "reported_host": response_host,
                "first_seen": data.get("firstseen"),
                "url_count": url_count,
                "urls": urls,
                "urlhaus_reference": data.get("urlhaus_reference"),
                "blacklists": data.get("blacklists") or {},
            }

        elif query_status in ("no_results", "not_found"):
            return self._format_result("NO_MATCH", query_term, "No matching malware record in URLhaus",
                                       query_scope=query_scope, query_status=query_status)
        elif query_status == "invalid_url":
            return self._format_result("ERROR", query_term,
                                       "URLhaus rejected the query term as an invalid URL (query_status=invalid_url)",
                                       query_scope=query_scope, query_status=query_status)
        elif query_status == "invalid_api_key":
            return self._format_result("AUTH_ERROR", query_term, "URLhaus returned invalid_api_key",
                                       query_scope=query_scope, query_status=query_status)
        else:
            return self._format_result("ERROR", query_term, f"URLhaus query status: {query_status}",
                                       query_scope=query_scope, query_status=query_status)

    def _format_result(self, status: str, term: str, message: str,
                       query_scope: str = None, query_status: str = None) -> dict:
        result = {
            "status": status,
            "provider": "URLhaus",
            "query_term": term,
            "hits": 0,
            "threat": None,
            "url_status": None,
            "tags": [],
            "date_added": None,
            "payload_count": 0,
            "message": message
        }
        if query_scope:
            result["query_scope"] = query_scope
        if query_status is not None:
            result["query_status"] = query_status
        return result
