"""In-process async Server-Sent Events pub/sub bus for live checkout progress."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator


class CheckoutEventBus:
    """Fan-out async pub/sub keyed by checkout_id."""

    def __init__(self) -> None:
        self._subscribers: dict[str, set[asyncio.Queue[dict[str, Any]]]] = defaultdict(
            set
        )

    @asynccontextmanager
    async def subscribe(
        self, checkout_id: str
    ) -> AsyncIterator[asyncio.Queue[dict[str, Any]]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=64)
        self._subscribers[checkout_id].add(queue)
        try:
            yield queue
        finally:
            subs = self._subscribers.get(checkout_id)
            if subs is not None:
                subs.discard(queue)
                if not subs:
                    self._subscribers.pop(checkout_id, None)

    def publish(self, checkout_id: str, event: dict[str, Any]) -> int:
        """Push an update to all active subscribers for checkout_id."""
        subs = self._subscribers.get(checkout_id)
        if not subs:
            return 0
        delivered = 0
        for queue in list(subs):
            try:
                queue.put_nowait(event)
                delivered += 1
            except asyncio.QueueFull:
                # Drop oldest event and enqueue latest state snapshot
                try:
                    queue.get_nowait()
                    queue.put_nowait(event)
                    delivered += 1
                except asyncio.QueueEmpty:
                    pass
        return delivered

    def active_subscriber_count(self) -> int:
        return sum(len(subs) for subs in self._subscribers.values())
