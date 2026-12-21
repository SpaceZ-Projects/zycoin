
import asyncio
import hashlib
import inspect
import json
import logging
from collections import OrderedDict
from .clients import BitcoreClient, ElectrumClient, LightwalletdClient
from .clients.api import (
    ClientCapabilityError,
    ClientDataError,
    normalize_balance,
    normalize_history,
    normalize_transaction,
)
from .clients.events import ClientEventEmitter, EVENT_TYPES
from .coin_loader import get_coin

logger = logging.getLogger(__name__)


class ClientManager(ClientEventEmitter):

    def __init__(self):
        self._init_event_emitter(None)
        self.clients = {}
        self.coin_configs = {}
        self.protocols = {}
        self.networks = {}
        self._switch_locks = {}
        self._last_status = {}
        self._seen_notifications = OrderedDict()
        self._notification_cache_size = 10000
        self._seen_events = OrderedDict()
        self._client_event_bridges = {}

        self.on_block_events = None
        self.on_address_events = None
        self.on_status = None

        self.ks = None

    def add(self, coin, protocol=None, *, network="mainnet"):
        coin_config = get_coin(coin)
        key = coin_config.ID
        if not isinstance(network, str) or network.casefold() not in {
            "mainnet",
            "testnet",
        }:
            raise ValueError("network must be 'mainnet' or 'testnet'")
        network = network.casefold()
        if network == "testnet" and coin_config.ID != "zec":
            raise ValueError("Testnet client support is configured only for ZEC")

        if key in self.clients:
            if self.networks.get(key, "mainnet") != network:
                raise ValueError(
                    f"Coin '{key}' is already registered for "
                    f"{self.networks.get(key, 'mainnet')}"
                )
            return self.clients[key]

        lightwalletd_servers = (
            coin_config.LIGHTWALLETD_SERVERS
            if network == "mainnet"
            else coin_config.LIGHTWALLETD_TESTNET_SERVERS
        )
        transport_ports = {"tcp": "t", "ssl": "s", "wss": "w"}
        electrum_protocols = [
            protocol_name
            for protocol_name, port_key in transport_ports.items()
            if coin_config.SERVERS and port_key in coin_config.DEFAULT_PORTS
        ]

        if protocol == "lightwalletd":
            if not lightwalletd_servers:
                raise ValueError(
                    f"Coin '{key}' has no Lightwalletd {network} servers"
                )
            protocols = ["lightwalletd"]

        elif protocol == "bitcore":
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
            elif lightwalletd_servers:
                protocols = ["lightwalletd"]
            else:
                raise ValueError(
                    f"Coin '{key}' has no Electrum servers, Bitcore API, "
                    "or Lightwalletd servers"
                )

        client = self._create_client(
            key,
            coin_config,
            protocols[0],
            network=network,
        )

        self.protocols[key] = protocols
        self.networks[key] = network
        self.coin_configs[key] = coin_config
        self._switch_locks[key] = asyncio.Lock()
        self.clients[key] = client
        self._attach_event_bridges(key, client)

        return client

    def add_event_listener(self, event_type, callback):
        super().add_event_listener(event_type, callback)
        for coin, client in tuple(self.clients.items()):
            self._attach_event_bridge(coin, client, event_type)

    def remove_event_listener(self, event_type, callback):
        removed = super().remove_event_listener(event_type, callback)
        if not self.has_event_listeners(event_type):
            for coin, client in tuple(self.clients.items()):
                self._detach_event_bridge(coin, client, event_type)
        return removed

    def _attach_event_bridges(self, coin, client):
        for event_type in EVENT_TYPES:
            if self.has_event_listeners(event_type):
                self._attach_event_bridge(coin, client, event_type)

    def _attach_event_bridge(self, coin, client, event_type):
        key = (id(client), event_type)
        if key in self._client_event_bridges:
            return

        async def route(event, coin=coin, client=client):
            await self._route_event(coin, client, event)

        client.add_event_listener(event_type, route)
        self._client_event_bridges[key] = route

    def _detach_event_bridge(self, coin, client, event_type):
        key = (id(client), event_type)
        callback = self._client_event_bridges.pop(key, None)
        if callback is not None:
            client.remove_event_listener(event_type, callback)

    def _create_client(self, coin, coin_config, protocol, *, network="mainnet"):
        if network != "mainnet" and protocol != "lightwalletd":
            raise ValueError(
                f"{protocol} does not support the selected {network} network"
            )
        if protocol in ("tcp", "ssl", "wss"):
            if not coin_config.SERVERS:
                raise ValueError(f"Coin '{coin}' has no Electrum servers")

            client = ElectrumClient(coin_config, protocol=protocol)

        elif protocol == "bitcore":
            if not coin_config.BITCORE_API:
                raise ValueError(f"Coin '{coin}' has no Bitcore API")

            client = BitcoreClient(coin_config)

        elif protocol == "lightwalletd":
            client = LightwalletdClient(coin_config, network=network)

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
        client._manager_legacy_callbacks = True
        client._legacy_events_enabled = False

        return client

    async def _route_status(self, coin, client, status):
        if self.clients.get(coin) is client:
            await self._on_status(coin, status)

    async def _route_notification(self, coin, client, data):
        if self.clients.get(coin) is client:
            await self._on_notification(coin, data)

    async def _route_event(self, coin, client, event):
        if self.clients.get(coin) is not client:
            return
        if event.get("coin") != coin:
            return
        if event.get("network") != self.networks.get(coin):
            return
        key = self._event_key(event)
        if key is not None and key in self._seen_events:
            self._seen_events.move_to_end(key)
            return
        if key is not None:
            self._seen_events[key] = None
            if len(self._seen_events) > self._notification_cache_size:
                self._seen_events.popitem(last=False)
        await self.dispatch_event(event)

    @staticmethod
    def _event_key(event):
        event_type = event.get("event_type")
        if event_type == "block":
            payload = event.get("block")
            identity = payload.get("hash") or payload.get("height") if isinstance(payload, dict) else None
            address = None
            confirmation = None
        elif event_type == "transaction":
            payload = event.get("transaction")
            identity = (
                payload.get("txid") or payload.get("tx_hash")
                if isinstance(payload, dict)
                else None
            )
            address = payload.get("address") if isinstance(payload, dict) else None
            confirmation = payload.get("confirmed") if isinstance(payload, dict) else None
        else:
            return None
        if identity is None:
            return None
        return (
            event.get("coin"),
            event.get("network"),
            event_type,
            str(identity),
            address,
            confirmation,
        )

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
            if kind == "tx":
                stable_value = (
                    kind,
                    identity,
                    value.get("address"),
                    value.get("confirmed"),
                )
            else:
                stable_value = (kind, identity)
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
                        protocol,
                        network=self.networks[coin],
                    )

                self.clients[coin] = client
                self._attach_event_bridges(coin, client)
                client._legacy_events_enabled = bool(
                    self.on_block_events or self.on_address_events
                )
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
                    if client is not previous_client:
                        for event_type in EVENT_TYPES:
                            self._detach_event_bridge(
                                coin,
                                client,
                                event_type,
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
                        protocol,
                        network=self.networks[key],
                    )

                    self.clients[key] = client
                    self._attach_event_bridges(key, client)
                    client._legacy_events_enabled = bool(
                        self.on_block_events or self.on_address_events
                    )
                    await client.connect()

                    try:
                        await current.close()
                    except Exception:
                        logger.exception(
                            "Failed to clean up previous client for %s",
                            key,
                        )
                    for event_type in EVENT_TYPES:
                        self._detach_event_bridge(
                            key,
                            current,
                            event_type,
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
                        for event_type in EVENT_TYPES:
                            self._detach_event_bridge(
                                key,
                                client,
                                event_type,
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

    async def close(self, coin):
        client = self.get(coin)
        await client.close()

    async def disconnect(self, coin):
        await self.close(coin)

    async def remove(self, coin):
        key = get_coin(coin).ID
        client = self.clients.get(key)
        if client is None:
            return None

        async with self._switch_locks[key]:
            await client.close()
            for event_type in EVENT_TYPES:
                self._detach_event_bridge(key, client, event_type)
            self.clients.pop(key, None)
            self.protocols.pop(key, None)
            self.networks.pop(key, None)
            self.coin_configs.pop(key, None)
            self._switch_locks.pop(key, None)
            self._last_status.pop(key, None)
            self._seen_notifications = OrderedDict(
                (item, value)
                for item, value in self._seen_notifications.items()
                if item[0] != key
            )
            self._seen_events = OrderedDict(
                (item, value)
                for item, value in self._seen_events.items()
                if item[0] != key
            )
            return client

    async def get_balance(self, coin, address):
        return normalize_balance(await self.get(coin).get_balance(address))

    async def get_utxos(self, coin, address):
        return await self.get(coin).get_utxos(address)

    async def get_history(self, coin, address):
        return normalize_history(await self.get(coin).get_history(address))

    async def get_transaction(self, coin, txid):
        result = await self.get(coin).get_transaction(txid, verbose=False)
        return normalize_transaction(result, txid)

    async def broadcast(self, coin, raw_transaction):
        if not isinstance(raw_transaction, str) or not raw_transaction:
            raise ValueError("raw_transaction must be a non-empty hex string")
        txid = await self.get(coin).broadcast(raw_transaction)
        if not isinstance(txid, str) or not txid:
            raise ClientDataError(
                "Client did not return a transaction ID after broadcast"
            )
        return txid

    async def get_fee(self, coin, *, blocks=None, transaction=None):
        return await self.get(coin).get_fee(
            blocks=blocks,
            transaction=transaction,
        )

    async def subscribe_address(self, coin, address):
        client = self.get(coin)
        subscribe = getattr(client, "subscribe_address", None)
        if not callable(subscribe):
            raise ClientCapabilityError(
                f"{self.get_protocol(coin)} does not support address subscriptions"
            )
        return await subscribe(address)

    async def unsubscribe_address(self, coin, address):
        client = self.get(coin)
        unsubscribe = getattr(client, "unsubscribe_address", None)
        if not callable(unsubscribe):
            raise ClientCapabilityError(
                f"{self.get_protocol(coin)} does not support address subscriptions"
            )
        return await unsubscribe(address)

    async def subscribe_headers(self, coin):
        client = self.get(coin)
        subscribe = getattr(client, "subscribe_headers", None)
        if not callable(subscribe):
            raise ClientCapabilityError(
                f"{self.get_protocol(coin)} does not support header subscriptions"
            )
        return await subscribe()

    async def unsubscribe_headers(self, coin):
        client = self.get(coin)
        unsubscribe = getattr(client, "unsubscribe_headers", None)
        if not callable(unsubscribe):
            raise ClientCapabilityError(
                f"{self.get_protocol(coin)} does not support header subscriptions"
            )
        return await unsubscribe()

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

        if isinstance(client, LightwalletdClient):
            return client.is_connected()

        return False

    def _get_protocol(self, client):
        if isinstance(client, ElectrumClient):
            return client.protocol

        if isinstance(client, BitcoreClient):
            return "bitcore"

        if isinstance(client, LightwalletdClient):
            return "lightwalletd"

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