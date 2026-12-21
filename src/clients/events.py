from datetime import datetime, timezone
import inspect
import logging
from collections.abc import Callable, Mapping
from typing import Any


logger = logging.getLogger(__name__)
EVENT_TYPES = frozenset({"block", "transaction", "status"})


class ClientEventEmitter:
    """Shared asynchronous event listener API for network clients."""

    def _init_event_emitter(self, coin, network: str = "mainnet") -> None:
        self._event_coin = coin.ID if coin is not None else None
        self._event_network = network
        self._event_listeners: dict[str, list[Callable]] = {
            event_type: [] for event_type in EVENT_TYPES
        }

    def add_event_listener(self, event_type: str, callback: Callable) -> None:
        if event_type not in EVENT_TYPES:
            raise ValueError(f"Unsupported event type: {event_type}")
        if not callable(callback):
            raise TypeError("event callback must be callable")
        listeners = self._event_listeners[event_type]
        if callback not in listeners:
            listeners.append(callback)

    def remove_event_listener(self, event_type: str, callback: Callable) -> bool:
        if event_type not in EVENT_TYPES:
            raise ValueError(f"Unsupported event type: {event_type}")
        listeners = self._event_listeners[event_type]
        try:
            listeners.remove(callback)
        except ValueError:
            return False
        return True

    def has_event_listeners(self, event_type: str) -> bool:
        if event_type not in EVENT_TYPES:
            raise ValueError(f"Unsupported event type: {event_type}")
        return bool(self._event_listeners[event_type])

    async def emit_event(self, event_type: str, **payload: Any) -> dict[str, Any]:
        if event_type not in EVENT_TYPES:
            raise ValueError(f"Unsupported event type: {event_type}")
        event = {
            "coin": self._event_coin,
            "network": self._event_network,
            "event_type": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "metadata": {},
        }
        event.update(payload)
        await self.dispatch_event(event)
        return event

    async def dispatch_event(self, event: Mapping[str, Any]) -> None:
        event_type = event.get("event_type")
        if event_type not in EVENT_TYPES:
            raise ValueError(f"Unsupported event type: {event_type}")
        for callback in tuple(self._event_listeners[event_type]):
            try:
                result = callback(dict(event))
                if inspect.isawaitable(result):
                    await result
            except Exception:
                logger.exception(
                    "%s event callback failed for coin %s",
                    event_type,
                    event.get("coin", getattr(self, "_event_coin", "unknown")),
                )
