"""
Bounded HTTP calls to free threat-intelligence providers (ThreatFox, URLhaus, AbuseIPDB).

* One retry, only for genuinely transient failures: connection errors (reset,
  refused, DNS hiccup), HTTP 502/503/504, and HTTP 429 when the provider asks to
  wait no more than ``MAX_RETRY_AFTER_SECONDS``. A request timeout is NOT retried:
  it has already consumed its share of the time budget.
* A per-investigation deadline (``provider_deadline``) caps every attempt, so the
  sequential provider calls of one investigation can never exceed the threat
  intelligence collector limit, retries included. When the deadline is spent the
  call fails fast with ``requests.Timeout`` (reported as TIMEOUT, never as a clean
  result).
* Every attempt is recorded (``last_attempts``) for evidence provenance.
"""
import contextlib
import contextvars
import logging
import time

import requests

logger = logging.getLogger(__name__)

TRANSIENT_STATUSES = frozenset({502, 503, 504})
MAX_RETRY_AFTER_SECONDS = 2.0
RETRY_DELAY_SECONDS = 0.5
MIN_ATTEMPT_SECONDS = 0.5

_deadline = contextvars.ContextVar('provider_deadline', default=None)
_attempt_log = contextvars.ContextVar('provider_attempt_log', default=None)


@contextlib.contextmanager
def provider_deadline(seconds):
    """All provider calls inside this block share one wall-clock budget."""
    token = _deadline.set(time.monotonic() + float(seconds))
    log_token = _attempt_log.set([])
    try:
        yield
    finally:
        _deadline.reset(token)
        _attempt_log.reset(log_token)


def attempt_log():
    """Attempts recorded inside the current ``provider_deadline`` block."""
    return list(_attempt_log.get() or [])


def _remaining():
    deadline = _deadline.get()
    return None if deadline is None else deadline - time.monotonic()


def _retry_after(response):
    value = (response.headers or {}).get('Retry-After')
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _log(provider, attempt, outcome, started):
    entry = {'provider': provider, 'attempt': attempt, 'outcome': outcome,
             'seconds': round(time.monotonic() - started, 3)}
    log = _attempt_log.get()
    if log is not None:
        log.append(entry)
    return entry


def request(method, url, *, provider, timeout, **kwargs):
    """``requests.request`` with one bounded retry for transient failures.

    Returns the final ``requests.Response``; raises the final ``requests`` exception.
    """
    last_exc = None
    response = None
    for attempt in (1, 2):
        remaining = _remaining()
        if remaining is not None and remaining < MIN_ATTEMPT_SECONDS:
            _log(provider, attempt, 'deadline_exhausted', time.monotonic())
            raise requests.exceptions.Timeout(f"{provider}: investigation time budget exhausted")
        attempt_timeout = timeout if remaining is None else min(timeout, remaining)
        started = time.monotonic()
        try:
            call = {'GET': requests.get, 'POST': requests.post}.get(method.upper())
            response = (call(url, timeout=attempt_timeout, **kwargs) if call else
                        requests.request(method, url, timeout=attempt_timeout, **kwargs))
        except requests.exceptions.Timeout:
            _log(provider, attempt, 'timeout', started)
            raise
        except requests.exceptions.ConnectionError as exc:
            _log(provider, attempt, f'connection_error:{type(exc).__name__}', started)
            last_exc = exc
            if attempt == 1 and _can_retry(timeout):
                time.sleep(RETRY_DELAY_SECONDS)
                continue
            raise
        _log(provider, attempt, f'HTTP {response.status_code}', started)
        status = response.status_code
        if attempt == 1 and status in TRANSIENT_STATUSES and _can_retry(timeout):
            time.sleep(RETRY_DELAY_SECONDS)
            continue
        if attempt == 1 and status == 429:
            wait = _retry_after(response)
            if wait is not None and 0 <= wait <= MAX_RETRY_AFTER_SECONDS and _can_retry(timeout + wait):
                logger.info("%s rate limited; retrying once after %.1fs (Retry-After)", provider, wait)
                time.sleep(wait)
                continue
        return response
    if response is not None:
        return response
    raise last_exc  # pragma: no cover - loop always returns or raises


def _can_retry(needed):
    remaining = _remaining()
    return remaining is None or remaining > min(needed, 2.0) + RETRY_DELAY_SECONDS
