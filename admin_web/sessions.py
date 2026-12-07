"""Bounded server-side sessions and rate limits for the local administrator."""

import hashlib
import re
from collections import deque
from dataclasses import dataclass
from secrets import compare_digest, token_urlsafe
from threading import Lock
from time import monotonic


COOKIE = "__Host-csm-admin"
AUTH_TTL = 4 * 60 * 60
AUTH_IDLE = 20 * 60
LOGIN_TTL = 10 * 60
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")


@dataclass
class Session:
    csrf: str
    revision: str | None
    expires: float
    last_seen: float


class Sessions:
    def __init__(self, clock=monotonic):
        self._clock = clock
        self._items = {}
        self._lock = Lock()

    @staticmethod
    def _key(token):
        if token and TOKEN.fullmatch(token):
            return hashlib.sha256(token.encode()).digest()
        return None

    def _purge(self, now):
        self._items = {key: session for key, session in self._items.items()
                       if now < session.expires and now - session.last_seen < AUTH_IDLE}

    def _issue(self, revision, now):
        token = token_urlsafe(32)
        session = Session(token_urlsafe(32), revision, now + (AUTH_TTL if revision else LOGIN_TTL), now)
        if len(self._items) >= 128:
            earliest = min(self._items, key=lambda key: self._items[key].last_seen)
            del self._items[earliest]
        self._items[self._key(token)] = session
        return token, session

    def anonymous(self):
        with self._lock:
            now = self._clock()
            self._purge(now)
            return self._issue(None, now)

    def find(self, token, *, revision=None):
        with self._lock:
            now = self._clock()
            self._purge(now)
            key = self._key(token)
            session = self._items.get(key)
            if session is None:
                return None
            if session.revision != revision:
                # An authenticated lookup without a matching verifier is invalid.
                if session.revision is not None and revision is not None:
                    del self._items[key]
                return None
            session.last_seen = now
            return session

    def promote(self, token, csrf, revision):
        with self._lock:
            now = self._clock()
            self._purge(now)
            key = self._key(token)
            current = self._items.get(key)
            if current is None or current.revision is not None or not compare_digest(current.csrf, csrf):
                return None
            del self._items[key]
            return self._issue(revision, now)

    def discard(self, token):
        with self._lock:
            self._items.pop(self._key(token), None)


class AttemptWindow:
    def __init__(self, count=5, seconds=60, clock=monotonic):
        self.count = count
        self.seconds = seconds
        self._clock = clock
        self._attempts = deque()
        self._lock = Lock()

    def admit(self):
        with self._lock:
            now = self._clock()
            while self._attempts and now - self._attempts[0] >= self.seconds:
                self._attempts.popleft()
            if len(self._attempts) >= self.count:
                return False
            self._attempts.append(now)
            return True
