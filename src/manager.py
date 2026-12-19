
import asyncio
import hashlib
import inspect
import json
import logging
from collections import OrderedDict
from .clients import ElectrumClient, BitcoreClient
from .coin_loader import get_coin

logger = logging.getLogger(__name__)


class ClientManager:

    def __init__(self):
        self.clients = {}
        self.coin_configs = {}
        self.protocols = {}
        self._switch_locks = {}
        self._last_status = {}
        self._seen_notifications = OrderedDict()
        self._notification_cache_size = 10000

        self.on_block_events = None
        self.on_address_events = None
        self.on_status = None

        self.ks = None

    def add(self, coin, protocol=None):
        coin_config = get_coin(coin)
        key = coin_config.ID

        if key in self.clients:
            return self.clients[key]

        transport_ports = {"tcp": "t", "ssl": "s", "wss": "w"}
        electrum_protocols = [
            protocol_name
            for protocol_name, port_key in transport_ports.items()
            if coin_config.SERVERS and port_key in coin_config.DEFAULT_PORTS
        ]

        if protocol == "bitcore":
            protocols = ["bitcore"] + electrum_protocols

        elif protocol in transport_ports:
            if protocol not in electrum_protocols:
                raise ValueError(
                    f"Coin '{key}' does not support Electrum {protocol}"
                )
            protocols = [protocol] + [
                p for p in electrum_protocols if p != protocol
            ]
            if coin_config.BITCORE_API:
                protocols.append("bitcore")

        else:
            if coin_config.SERVERS:
                protocols = electrum_protocols.copy()
                if coin_config.BITCORE_API:
                    protocols.append("bitcore")
            elif coin_config.BITCORE_API:
                protocols = ["bitcore"]
            else:
                raise ValueError(
                    f"Coin '{key}' has no Electrum servers or Bitcore API"
                )

        client = self._create_client(
            key,
            coin_config,
            protocols[0]
        )

        self.protocols[key] = protocols
        self.coin_configs[key] = coin_config
        self._switch_locks[key] = asyncio.Lock()
        self.clients[key] = client

        return client

    def _create_client(self, coin, coin_config, protocol):
        if protocol in ("tcp", "ssl", "wss"):
            if not coin_config.SERVERS:
                raise ValueError(f"Coin '{coin}' has no Electrum servers")

            client = ElectrumClient(coin_config, protocol=protocol)

        elif protocol == "bitcore":
            if not coin_config.BITCORE_API:
                raise ValueError(f"Coin '{coin}' has no Bitcore API")

            client = BitcoreClient(coin_config)

        else:
            raise ValueError(f"Unknown protocol: {protocol}")

        client.on_status = lambda status, coin=coin, client=client: (
            self._route_status(coin, client, status)
        )

        client.on_block_events = lambda data, coin=coin, client=client: (
            self._route_notification(coin, client, data)
        )

        client.on_address_events = lambda data, coin=coin, client=client: (
            self._route_notification(coin, client, data)
        )

        return client

    async def _route_status(self, coin, client, status):
        if self.clients.get(coin) is client:
            await self._on_status(coin, status)

    async def _route_notification(self, coin, client, data):
        if self.clients.get(coin) is client:
            await self._on_notification(coin, data)

    async def _on_status(self, coin, status):
        if self._last_status.get(coin) == status:
            return
        self._last_status[coin] = status
        if self.on_status:
            data = {
                "coin": coin,
                "status": status,
            }
            try:
                result = self.on_status(data)
                if inspect.isawaitable(result):
                    await result
            except Exception:
                logger.exception("Status callback failed for %s", coin)

    def _notification_key(self, coin, data):
        kind = "block" if "block" in data else "tx" if "tx" in data else None
        if kind is None:
            return None
        value = data[kind]
        identity = value.get("hash") if kind == "block" else value.get("txid")
        if identity:
            address = value.get("address") if kind == "tx" else None
            stable_value = (kind, identity, address)
        else:
            stable_value = (
                kind,
                json.dumps(data, sort_keys=True, separators=(",", ":"), default=str),
            )
        serialized = json.dumps(stable_value, separators=(",", ":"))
        digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
        return coin, digest

    async def _on_notification(self, coin, data):
        key = self._notification_key(coin, data)
        if key is not None and key in self._seen_notifications:
            self._seen_notifications.move_to_end(key)
            return
        if key is not None:
            self._seen_notifications[key] = None
            if len(self._seen_notifications) > self._notification_cache_size:
                self._seen_notifications.popitem(last=False)

        data = dict(data)
        if "block" in data:
            data["block"] = dict(data["block"], coin=coin)

            if self.on_block_events:
                try:
                    result = self.on_block_events(data)
                    if inspect.isawaitable(result):
                        await result
                except Exception:
                    logger.exception("Block notification callback failed for %s", coin)

        elif "tx" in data:
            data["tx"] = dict(data["tx"], coin=coin)

            if self.on_address_events:
                try:
                    result = self.on_address_events(data)
                    if inspect.isawaitable(result):
                        await result
                except Exception:
                    logger.exception(
                        "Address notification callback failed for %s",
                        coin,
                    )

    def get(self, coin):
        key = get_coin(coin).ID

        if key not in self.clients:
            raise ValueError(
                f"Coin is not registered: {coin}"
            )

        return self.clients[key]

    async def connect(self, coin):
        key = get_coin(coin).ID

        if key not in self.clients:
            raise ValueError(
                f"Coin is not registered: {coin}"
            )

        async with self._switch_locks[key]:
            return await self._connect_with_fallback(key)

    async def _connect_with_fallback(self, coin):
        protocols = self.protocols[coin]
        coin_config = self.coin_configs[coin]

        current = self.clients.get(coin)
        current_protocol = self._get_protocol(current)

        ordered = protocols.copy()

        if current_protocol in ordered:
            ordered.remove(current_protocol)
            ordered.insert(0, current_protocol)

        last_error = None

        for protocol in ordered:
            client = None
            previous_client = self.clients.get(coin)
            try:
                if self._get_protocol(current) == protocol:
                    client = current
                else:
                    client = self._create_client(
                        coin,
                        coin_config,
                        protocol
                    )

                self.clients[coin] = client
                await client.connect()

                return client

            except Exception as e:
                last_error = e

                if client is not None:
                    try:
                        await client.close()
                    except Exception:
                        logger.exception(
                            "Failed to clean up %s client after connection error",
                            coin,
                        )
                if self.clients.get(coin) is client:
                    if previous_client is None:
                        self.clients.pop(coin, None)
                    else:
                        self.clients[coin] = previous_client

        raise ConnectionError(
            f"Unable to connect to {coin} using "
            f"{', '.join(ordered)}"
        ) from last_error

    async def connect_all(self):
        if not self.clients:
            return

        await asyncio.gather(
            *(
                self._connect_client(coin)
                for coin in self.clients
            )
        )

    async def _connect_client(self, coin):
        try:
            await self.connect(coin)

        except Exception as e:
            logger.warning("Unable to connect client for %s: %s", coin, e)

    async def switch(self, coin):
        key = get_coin(coin).ID

        if key not in self.clients:
            raise ValueError(
                f"Coin is not registered: {coin}"
            )

        async with self._switch_locks[key]:
            current = self.clients[key]
            current_protocol = self._get_protocol(current)

            protocols = self.protocols[key]

            alternatives = [
                protocol
                for protocol in protocols
                if protocol != current_protocol
            ]

            if not alternatives:
                raise ConnectionError(
                    f"No alternative protocol available for {key}"
                )

            coin_config = self.coin_configs[key]

            last_error = None

            for protocol in alternatives:
                client = None

                try:
                    client = self._create_client(
                        key,
                        coin_config,
                        protocol
                    )

                    self.clients[key] = client
                    await client.connect()

                    try:
                        await current.close()
                    except Exception:
                        logger.exception(
                            "Failed to clean up previous client for %s",
                            key,
                        )

                    return client

                except Exception as e:
                    last_error = e

                    if client:
                        if self.clients.get(key) is client:
                            self.clients[key] = current
                        try:
                            await client.close()
                        except Exception:
                            logger.exception(
                                "Failed to clean up switched client for %s",
                                key,
                            )
                    if current.is_connected():
                        await self._on_status(key, "connected")

            raise ConnectionError(
                f"Unable to switch {key} from "
                f"{current_protocol}"
            ) from last_error

    async def reconnect(self, coin):
        key = get_coin(coin).ID

        if key not in self.clients:
            raise ValueError(f"Coin is not registered: {coin}")
        async with self._switch_locks[key]:
            client = self.clients[key]
            try:
                await client.reconnect()
                return client
            except Exception:
                logger.warning(
                    "Client reconnect failed for %s; trying protocol fallback",
                    key,
                    exc_info=True,
                )
                try:
                    await client.close()
                except Exception:
                    logger.exception(
                        "Failed to clean up %s client after reconnect error",
                        key,
                    )
                return await self._connect_with_fallback(key)

    async def disconnect(self, coin):
        client = self.get(coin)
        await client.close()

    async def disconnect_all(self):
        results = await asyncio.gather(
            *(client.close() for client in self.clients.values()),
            return_exceptions=True,
        )
        errors = [result for result in results if isinstance(result, Exception)]
        if errors:
            raise RuntimeError(
                f"Failed to close {len(errors)} client(s)"
            ) from errors[0]

    def is_connected(self, coin=None):
        if coin is None:
            return any(
                self.is_connected(key)
                for key in self.clients
            )

        client = self.get(coin)

        if isinstance(client, ElectrumClient):
            return client.is_connected()

        if isinstance(client, BitcoreClient):
            return client.is_connected()

        return False

    def _get_protocol(self, client):
        if isinstance(client, ElectrumClient):
            return client.protocol

        if isinstance(client, BitcoreClient):
            return "bitcore"

        return None

    def get_protocol(self, coin):
        return self._get_protocol(self.get(coin))

    def __getitem__(self, coin):
        return self.get(coin)

    def __contains__(self, coin):
        try:
            return get_coin(coin).ID in self.clients
        except (TypeError, ValueError):
            return False

    def __len__(self):
        return len(self.clients)