"""
Rate Limiter - Prevents abuse and resource exhaustion.
"""

import time
import hashlib
import structlog
from collections import defaultdict
from typing import Optional

logger = structlog.get_logger(__name__)


class RateLimitExceeded(Exception):
    """Raised when a client exceeds the rate limit."""

    def __init__(self, message: str, retry_after_seconds: float):
        self.message = message
        self.retry_after_seconds = retry_after_seconds
        super().__init__(self.message)


class SlidingWindowRateLimiter:
    """Sliding window rate limiter."""

    def __init__(self, max_requests: int = 30, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._request_log: dict[str, list[float]] = defaultdict(list)
        self._total_blocked = 0
        self._total_allowed = 0

    def _get_client_key(
        self,
        session_id: Optional[str] = None,
        patient_id: Optional[str] = None,
        ip_address: Optional[str] = None,
    ) -> str:
        raw_key = session_id or ip_address or patient_id or "anonymous"
        return hashlib.sha256(raw_key.encode()).hexdigest()[:16]

    def _cleanup_window(self, client_key: str, current_time: float) -> None:
        cutoff = current_time - self.window_seconds
        self._request_log[client_key] = [
            ts for ts in self._request_log[client_key] if ts > cutoff
        ]

    def _cleanup_stale_clients(self, current_time: float) -> None:
        if (self._total_allowed + self._total_blocked) % 100 != 0:
            return

        cutoff = current_time - (self.window_seconds * 10)
        stale_keys = [
            key
            for key, timestamps in self._request_log.items()
            if not timestamps or max(timestamps) < cutoff
        ]
        for key in stale_keys:
            del self._request_log[key]

        if stale_keys:
            logger.debug(
                "rate_limiter_cleanup",
                removed_clients=len(stale_keys),
                remaining_clients=len(self._request_log),
            )

    def check(
        self,
        session_id: Optional[str] = None,
        patient_id: Optional[str] = None,
        ip_address: Optional[str] = None,
    ) -> dict:
        current_time = time.time()
        client_key = self._get_client_key(session_id, patient_id, ip_address)

        self._cleanup_window(client_key, current_time)
        self._cleanup_stale_clients(current_time)

        request_count = len(self._request_log[client_key])

        if request_count >= self.max_requests:
            self._total_blocked += 1
            oldest_in_window = min(self._request_log[client_key])
            retry_after = (oldest_in_window + self.window_seconds) - current_time
            retry_after = max(retry_after, 1.0)

            logger.warning(
                "rate_limit_exceeded",
                client_key_hash=client_key[:8],
                request_count=request_count,
                max_requests=self.max_requests,
                retry_after_seconds=round(retry_after, 2),
                total_blocked=self._total_blocked,
            )

            raise RateLimitExceeded(
                message=(
                    f"Rate limit exceeded: {request_count}/{self.max_requests} "
                    f"requests in {self.window_seconds}s window. "
                    f"Please retry after {retry_after:.1f} seconds."
                ),
                retry_after_seconds=retry_after,
            )

        self._request_log[client_key].append(current_time)
        self._total_allowed += 1

        remaining = self.max_requests - (request_count + 1)

        if self._request_log[client_key]:
            oldest = min(self._request_log[client_key])
            reset_after = (oldest + self.window_seconds) - current_time
        else:
            reset_after = self.window_seconds

        logger.debug(
            "rate_limit_check_passed",
            client_key_hash=client_key[:8],
            requests_used=request_count + 1,
            remaining=remaining,
        )

        return {
            "allowed": True,
            "remaining": remaining,
            "reset_after": round(reset_after, 2),
            "limit": self.max_requests,
            "used": request_count + 1,
        }

    def get_client_usage(
        self,
        session_id: Optional[str] = None,
        patient_id: Optional[str] = None,
        ip_address: Optional[str] = None,
    ) -> dict:
        current_time = time.time()
        client_key = self._get_client_key(session_id, patient_id, ip_address)
        self._cleanup_window(client_key, current_time)

        request_count = len(self._request_log[client_key])
        remaining = max(0, self.max_requests - request_count)

        return {
            "limit": self.max_requests,
            "used": request_count,
            "remaining": remaining,
            "window_seconds": self.window_seconds,
        }

    def reset_client(
        self,
        session_id: Optional[str] = None,
        patient_id: Optional[str] = None,
        ip_address: Optional[str] = None,
    ) -> None:
        client_key = self._get_client_key(session_id, patient_id, ip_address)
        if client_key in self._request_log:
            del self._request_log[client_key]
            logger.info("rate_limit_reset", client_key_hash=client_key[:8])

    def reset_all(self) -> None:
        count = len(self._request_log)
        self._request_log.clear()
        self._total_blocked = 0
        self._total_allowed = 0
        logger.info("rate_limit_reset_all", cleared_clients=count)

    def get_stats(self) -> dict:
        return {
            "total_allowed": self._total_allowed,
            "total_blocked": self._total_blocked,
            "active_clients": len(self._request_log),
            "block_rate_percent": (
                round(
                    (self._total_blocked / (self._total_allowed + self._total_blocked)) * 100,
                    2,
                )
                if (self._total_allowed + self._total_blocked) > 0
                else 0.0
            ),
            "config": {
                "max_requests": self.max_requests,
                "window_seconds": self.window_seconds,
            },
        }
