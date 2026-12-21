
import asyncio
import hashlib
import inspect
import json
import logging
import ssl
import time
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from ..crypto import address_to_scripthash
from .api import ClientAPIMixin
from .events import ClientEventEmitter

IS_WEB = False
logger = logging.getLogger(__name__)

try:
    from js import WebSocket
    IS_WEB = True
except ModuleNotFoundError:
    import websockets


class ElectrumClient(ClientAPIMixin, ClientEventEmitter):
    """Asynchronous Electrum protocol client supporting TCP, SSL, and WebSockets.
    
    Manages connection lifecycles, JSON-RPC requests, keepalive pings, and real-time
    block/address subscriptions.
    """

    def __init__(
        self,
        coin: Any,
        protocol: Optional[str] = None,
        timeout: float = 30,
    ) -> None:
        self.coin = coin
        self.network = "mainnet"
        self._init_event_emitter(coin, self.network)
        self.height: int = 0
        self.protocol: str = protocol or ("wss" if IS_WEB else "ssl")
        self.timeout = timeout
        self.base_url: Optional[Union[str, Tuple[str, int]]] = None
        self.url: Optional[str] = coin.BITCORE_API.rstrip("/") if coin.BITCORE_API else None

        # Transport handles
        self.ws: Optional[Any] = None
        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None
        self.reader_task: Optional[asyncio.Task] = None

        # RPC state management
        self._id: int = 0
        self._pending: Dict[int, asyncio.Future] = {}

        # Event callbacks
        self.on_block_events: Optional[Callable[[Dict[str, Any]], Any]] = None
        self.on_address_events: Optional[Callable[[Dict[str, Any]], Any]] = None
        self.on_status: Optional[Callable[[str], Any]] = None
        self._subscribed_addresses: Dict[str, str] = {}

        # Background tasks & synchronization
        self._keepalive_task: Optional[asyncio.Task] = None
        self._loop: asyncio.AbstractEventLoop = asyncio.get_running_loop()
        self._connected: asyncio.Event = asyncio.Event()
        self._connecting: bool = False
        self._closed = False
        self._connect_lock = asyncio.Lock()
        self._status: Optional[str] = None
        self._notification_tasks: set[asyncio.Task] = set()
        self._headers_subscribed = False
        self._last_header_event_hash: Optional[str] = None

    def is_connected(self) -> bool:
        return (
            self._connected.is_set()
            and self._status not in ("disconnected", "reconnecting")
        )

    def build_target(self, host: str) -> Union[str, Tuple[str, int]]:
        """Resolves a server host and protocol into a connection target (URL or host/port tuple)."""
        ports = self.coin.DEFAULT_PORTS
        port_key = {"wss": "w", "ws": "w", "ssl": "s", "tcp": "t"}.get(
            self.protocol
        )
        if port_key is None or port_key not in ports:
            raise ValueError(
                f"Electrum protocol {self.protocol!r} has no configured port"
            )
        if self.protocol == "wss":
            return f"wss://{host}:{ports['w']}"
        elif self.protocol == "ws":
            return f"ws://{host}:{ports['w']}"
        elif self.protocol == "ssl":
            return (host, int(ports["s"]))
        elif self.protocol == "tcp":
            return (host, int(ports["t"]))
        raise ValueError(f"Unsupported protocol: {self.protocol}")

    async def _benchmark_server(self, host: str, timeout: float = 5.0) -> Tuple[Union[str, Tuple[str, int]], float]:
        """Measures network latency to an individual Electrum server."""
        target = self.build_target(host)
        start = time.perf_counter()
        
        try:
            if self.protocol in ("ws", "wss"):
                if IS_WEB:
                    ws = WebSocket.new(target)
                    future: asyncio.Future = self._loop.create_future()

                    def on_open(_: Any) -> None:
                        if not future.done():
                            future.set_result(
                                (time.perf_counter() - start) * 1000
                            )

                    def on_error(_: Any) -> None:
                        if not future.done():
                            future.set_exception(
                                ConnectionError("WebSocket connection failed")
                            )

                    ws.onopen = on_open
                    ws.onerror = on_error
                    latency = await asyncio.wait_for(future, timeout=timeout)
                    ws.close()
                else:
                    websocket = await asyncio.wait_for(
                        websockets.connect(target),
                        timeout=timeout,
                    )
                    latency = (time.perf_counter() - start) * 1000
                    await websocket.close()
                return (target, latency)
            else:
                host_str, port = target
                ssl_ctx = ssl.create_default_context() if self.protocol == "ssl" else None
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host_str, port, ssl=ssl_ctx),
                    timeout=timeout
                )
                latency = (time.perf_counter() - start) * 1000
                writer.close()
                await writer.wait_closed()
                return (target, latency)

        except Exception as exc:
            logger.debug(
                "Electrum server probe failed for %s: %s",
                target,
                exc,
            )
            return (target, float("inf"))

    async def _select_fastest_server(self) -> Union[str, Tuple[str, int]]:
        """Pings all available servers concurrently and returns the target with the lowest latency."""
        return (await self._rank_server_targets())[0]

    async def connect(self) -> None:
        """Connects to the optimal (lowest latency) available Electrum server."""
        async with self._connect_lock:
            if self._connected.is_set():
                return

            self._closed = False
            self._connecting = True
            await self._notify_status("connecting")

            try:
                targets = await self._rank_server_targets()
                errors = []
                for target in targets:
                    self.base_url = target
                    try:
                        if self.protocol in ("ws", "wss"):
                            if IS_WEB:
                                await self._connect_websocket()
                            else:
                                await self._connect_native_websocket()
                        else:
                            await self._connect_tcp()

                        self._connected.set()
                        await self._notify_status("connected")
                        await self._restore_subscriptions()
                        if (
                            self.has_event_listeners("block")
                            and not self._headers_subscribed
                        ):
                            await self._subscribe_headers_connected()
                        if (
                            self._keepalive_task is None
                            or self._keepalive_task.done()
                        ):
                            self._keepalive_task = self._loop.create_task(
                                self._keepalive_loop()
                            )
                        return
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        errors.append(exc)
                        await self._close_transport()

                raise ConnectionError(
                    "Failed to connect to any Electrum server"
                ) from (errors[-1] if errors else None)
            except asyncio.CancelledError:
                raise
            except Exception:
                self._connected.clear()
                await self._fail_pending(
                    ConnectionError("Electrum connection failed")
                )
                await self._notify_status("disconnected")
                raise
            finally:
                self._connecting = False

    async def ensure_connected(self) -> None:
        """Ensures the client has an active connection, triggering a connection attempt if necessary."""
        await self.connect()
        if not self._connected.is_set():
            raise ConnectionError("Electrum client is not connected")

    async def _rank_server_targets(self):
        if not self.coin.SERVERS:
            raise ConnectionError("Coin has no Electrum servers")
        results = await asyncio.gather(
            *(self._benchmark_server(host) for host in self.coin.SERVERS)
        )
        reachable = sorted(
            (
                (target, latency)
                for target, latency in results
                if latency != float("inf")
            ),
            key=lambda result: result[1],
        )
        if not reachable:
            raise ConnectionError("Failed to connect to any Electrum server")
        return [target for target, _ in reachable]

    async def _connect_websocket(self) -> None:
        """Establishes and configures a WebSocket connection for browser-based environments."""
        self.ws = WebSocket.new(self.base_url)
        future: asyncio.Future = self._loop.create_future()

        async def on_open(_: Any) -> None:
            self._connected.set()
            await self._notify_status("connected")
            if not future.done():
                future.set_result(True)

        def on_error(_: Any) -> None:
            self._connected.clear()
            if not future.done():
                future.set_exception(ConnectionError("WebSocket connection failed"))

        async def on_message(event: Any) -> None:
            await self._dispatch_message(event.data)

        async def on_close(_: Any) -> None:
            await self._mark_disconnected()

        self.ws.onopen = on_open
        self.ws.onerror = on_error
        self.ws.onmessage = on_message
        self.ws.onclose = on_close

        try:
            await asyncio.wait_for(future, timeout=self.timeout)
        except BaseException:
            try:
                self.ws.close()
            except Exception:
                pass
            self.ws = None
            raise

    async def _connect_native_websocket(self) -> None:
        self.ws = await asyncio.wait_for(
            websockets.connect(self.base_url),
            timeout=self.timeout,
        )
        self.reader_task = self._loop.create_task(
            self._websocket_reader_loop()
        )

    async def _websocket_reader_loop(self) -> None:
        try:
            async for message in self.ws:
                await self._dispatch_message(str(message))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Electrum WebSocket reader failed: %s", exc)
        finally:
            await self._mark_disconnected()

    async def _connect_tcp(self) -> None:
        """Establishes a TCP or SSL connection socket."""
        try:
            host, port = self.base_url  # type: ignore
            ssl_ctx = ssl.create_default_context() if self.protocol == "ssl" else None
            self.reader, self.writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ssl_ctx),
                timeout=self.timeout,
            )
            
            self.reader_task = self._loop.create_task(
                self._tcp_reader_loop()
            )

        except Exception:
            self._connected.clear()
            raise

    async def _tcp_reader_loop(self) -> None:
        """Continuously reads line-delimited JSON-RPC frames over TCP/SSL."""
        try:
            while self.reader:
                line = await self.reader.readline()
                if not line:
                    break

                try:
                    await self._dispatch_message(line.decode().strip())
                except Exception as exc:
                    logger.error("Electrum TCP message handling failed: %s", exc)

        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Electrum TCP reader failed: %s", exc)
        finally:
            await self._mark_disconnected()

    async def reconnect(self) -> None:
        """Closes the current socket state and re-establishes connection."""
        await self._notify_status("reconnecting")
        await self.close()
        await self.connect()

    async def close(self) -> None:
        """Closes all active socket connections and cancels pending futures."""
        async with self._connect_lock:
            self._closed = True
            await self._close_transport()
            await self._cancel_task("reader_task")
            await self._cancel_task("_keepalive_task")
            for task in tuple(self._notification_tasks):
                task.cancel()
            if self._notification_tasks:
                await asyncio.gather(
                    *self._notification_tasks,
                    return_exceptions=True,
                )
            self._notification_tasks.clear()
            self._connected.clear()
            await self._fail_pending(ConnectionError("Connection closed"))
            await self._notify_status("disconnected")

    async def _cancel_task(self, name: str) -> None:
        task = getattr(self, name)
        if task is None:
            return
        setattr(self, name, None)
        if task is asyncio.current_task():
            return
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    async def _fail_pending(self, error: Exception) -> None:
        pending, self._pending = self._pending, {}
        for future in pending.values():
            if not future.done():
                future.set_exception(error)

    async def _mark_disconnected(self) -> None:
        was_connected = self._connected.is_set()
        self._connected.clear()
        await self._fail_pending(ConnectionError("Electrum connection closed"))
        await self._cancel_task("_keepalive_task")
        await self._close_transport()
        if was_connected and not self._closed:
            await self._notify_status("disconnected")

    async def _notify_status(self, status: str) -> None:
        if status == self._status:
            return
        self._status = status
        await self.emit_event(
            "status",
            status=status,
            metadata={"source": "electrum"},
        )
        if self.on_status is None:
            return
        try:
            result = self.on_status(status)
            if inspect.isawaitable(result):
                await result
        except Exception:
            logger.exception("Electrum status callback failed")

    async def _restore_subscriptions(self) -> None:
        if self._headers_subscribed:
            response = await self._send_connected(
                "blockchain.headers.subscribe"
            )
            await self._handle_initial_header(response)
        for scripthash in tuple(self._subscribed_addresses):
            await self._send_connected(
                "blockchain.scripthash.subscribe",
                [scripthash],
            )

    async def _subscribe_headers_connected(self) -> None:
        self._headers_subscribed = True
        response = await self._send_connected("blockchain.headers.subscribe")
        await self._handle_initial_header(response)

    async def _handle_initial_header(self, response: Any) -> None:
        if not isinstance(response, dict):
            return
        height = response.get("height")
        header_hex = response.get("hex")
        if isinstance(height, int) and not isinstance(height, bool):
            self.height = height
        if isinstance(header_hex, str):
            await self._handle_block_header(header_hex, height)

    async def _close_transport(self) -> None:
        await self._cancel_task("reader_task")
        if self.ws is not None:
            try:
                if IS_WEB:
                    self.ws.close()
                else:
                    await self.ws.close()
            except Exception:
                logger.debug("Error closing Electrum WebSocket", exc_info=True)
            self.ws = None
        if self.writer is not None:
            self.writer.close()
            try:
                await self.writer.wait_closed()
            except Exception:
                logger.debug("Error closing Electrum TCP writer", exc_info=True)
            self.writer = None
        self.reader = None

    def _spawn_notification(self, coroutine) -> None:
        task = self._loop.create_task(coroutine)
        self._notification_tasks.add(task)
        task.add_done_callback(self._notification_done)

    def _notification_done(self, task: asyncio.Task) -> None:
        self._notification_tasks.discard(task)
        if task.cancelled():
            return
        error = task.exception()
        if error is not None:
            logger.error("Electrum notification task failed: %s", error)

    async def _dispatch_message(self, raw: str) -> None:
        """Parses incoming JSON-RPC messages and routes responses or server notifications."""
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            return

        try:
            # Handle RPC responses matching request IDs
            if "id" in msg:
                fut = self._pending.pop(msg["id"], None)
                if fut and not fut.done():
                    if msg.get("error"):
                        fut.set_exception(Exception(str(msg["error"])))
                    else:
                        fut.set_result(msg.get("result"))
            
            # Handle unsolicited server notifications / subscriptions
            else:
                method = msg.get("method")
                if method == "blockchain.headers.subscribe":
                    if self.on_block_events or self.has_event_listeners("block"):
                        header = msg["params"][0]
                        self.height = header["height"]
                        header_hex = header["hex"]
                        self._spawn_notification(
                            self._handle_block_header(header_hex, self.height)
                        )

                elif method == "blockchain.scripthash.subscribe":
                    if (
                        self.on_address_events
                        or self.has_event_listeners("transaction")
                    ):
                        scripthash = msg["params"][0]
                        address = self._subscribed_addresses.get(scripthash)
                        if address:
                            self._spawn_notification(
                                self._handle_scripthash_notification(address)
                            )

        except Exception as exc:
            logger.error("Electrum notification handling failed: %s", exc)

    async def _handle_block_header(
        self,
        header_hex: str,
        height: Optional[int] = None,
    ) -> None:
        """Decodes a block header and invokes the block event callback."""
        header = bytes.fromhex(header_hex)
        blockhash = hashlib.sha256(hashlib.sha256(header).digest()).digest()[::-1].hex()
        duplicate = blockhash == self._last_header_event_hash
        if not duplicate:
            self._last_header_event_hash = blockhash
        block = {"hash": blockhash}
        if height is not None:
            block["height"] = height
        if not duplicate:
            await self.emit_event(
                "block",
                block=block,
                metadata={"source": "electrum", "subscription": "headers"},
            )
        if self.on_block_events is not None:
            try:
                result = self.on_block_events({
                    "block": {"hash": blockhash}
                })
                if inspect.isawaitable(result):
                    await result
            except Exception:
                logger.exception("Electrum block callback failed")

    async def _handle_scripthash_notification(self, address: str) -> None:
        """Fetches pending transactions for an updated address script hash."""
        mempool = await self.get_mempool(address)
        txids = {tx["tx_hash"]: tx for tx in mempool}
        for txid in txids:
            transaction = {
                "address": address,
                "txid": txid,
                "confirmed": False,
            }
            await self.emit_event(
                "transaction",
                transaction=transaction,
                metadata={
                    "source": "electrum",
                    "subscription": "blockchain.scripthash.subscribe",
                },
            )
            if self.on_address_events is not None:
                try:
                    result = self.on_address_events({
                        "tx": {"address": address, "txid": txid}
                    })
                    if inspect.isawaitable(result):
                        await result
                except Exception:
                    logger.exception("Electrum transaction callback failed")

    async def send(
        self,
        method: str,
        params: Optional[List[Any]] = None,
        timeout: Optional[float] = None,
    ) -> Any:
        """Sends a JSON-RPC request to the connected Electrum server and awaits the response."""
        await self.ensure_connected()
        return await self._send_connected(method, params, timeout)

    async def _send_connected(
        self,
        method: str,
        params: Optional[List[Any]] = None,
        timeout: Optional[float] = None,
    ) -> Any:
        if params is None:
            params = []

        self._id += 1
        req_id = self._id

        request = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params,
        }

        future = self._loop.create_future()
        self._pending[req_id] = future

        raw = json.dumps(request)

        try:
            if self.protocol in ("ws", "wss"):
                if self.ws is None:
                    raise ConnectionError("Electrum WebSocket is not connected")
                if IS_WEB:
                    self.ws.send(raw)
                else:
                    await self.ws.send(raw)
            else:
                if not self.writer:
                    raise ConnectionError("TCP writer not ready")
                self.writer.write((raw + "\n").encode())
                await self.writer.drain()

            return await asyncio.wait_for(
                future,
                timeout=self.timeout if timeout is None else timeout,
            )
        except BaseException:
            self._pending.pop(req_id, None)
            if not future.done():
                future.cancel()
            raise

    async def _keepalive_loop(self, interval: int = 30) -> None:
        """Periodically pings the server to keep the connection alive."""
        try:
            while True:
                await asyncio.sleep(interval)
                if self._connected.is_set():
                    try:
                        await self.ping()
                    except Exception as exc:
                        logger.warning("Electrum keepalive failed: %s", exc)
                        await self._mark_disconnected()
                        return
        except asyncio.CancelledError:
            pass

    # Electrum JSON-RPC API Methods

    async def subscribe_headers(self) -> Dict[str, Any]:
        """Subscribes to block header notifications."""
        self._headers_subscribed = True
        response = await self.send("blockchain.headers.subscribe")
        await self._handle_initial_header(response)
        return response

    async def unsubscribe_headers(self) -> Any:
        """Unsubscribes from block header notifications."""
        self._headers_subscribed = False
        return await self.send("blockchain.headers.unsubscribe")

    async def subscribe_address(self, address: str) -> Any:
        """Subscribes to updates for a specific cryptocurrency address."""
        sh = address_to_scripthash(address, self.coin)
        self._subscribed_addresses[sh] = address
        try:
            return await self.send("blockchain.scripthash.subscribe", [sh])
        except Exception:
            if not self._connected.is_set():
                self._subscribed_addresses.pop(sh, None)
            raise

    async def unsubscribe_address(self, address: str) -> Any:
        """Unsubscribes from updates for a specific address."""
        sh = address_to_scripthash(address, self.coin)
        self._subscribed_addresses.pop(sh, None)
        return await self.send("blockchain.scripthash.unsubscribe", [sh])

    async def get_balance(self, address: str) -> Dict[str, Any]:
        """Gets the confirmed and unconfirmed balance for an address."""
        sh = address_to_scripthash(address, self.coin)
        return await self.send("blockchain.scripthash.get_balance", [sh])

    async def get_history(self, address: str) -> List[Dict[str, Any]]:
        """Gets the transaction history for an address."""
        sh = address_to_scripthash(address, self.coin)
        return await self.send("blockchain.scripthash.get_history", [sh])

    async def get_listunspent(self, address: str) -> List[Dict[str, Any]]:
        """Gets unspent transaction outputs (UTXOs) for an address."""
        sh = address_to_scripthash(address, self.coin)
        return await self.send("blockchain.scripthash.listunspent", [sh])

    async def get_mempool(self, address: str) -> List[Dict[str, Any]]:
        """Gets unconfirmed mempool transactions for an address."""
        sh = address_to_scripthash(address, self.coin)
        return await self.send("blockchain.scripthash.get_mempool", [sh])

    async def get_transaction(self, txid: str, verbose: bool = True) -> Any:
        """Retrieves raw or verbose transaction data by transaction hash."""
        return await self.send("blockchain.transaction.get", [txid, verbose])

    async def broadcast(self, tx_hex: str) -> Any:
        """Broadcasts a raw signed transaction hex to the network."""
        return await self.send("blockchain.transaction.broadcast", [tx_hex])

    async def estimate_fee(self, blocks: int) -> Any:
        """Estimates the transaction fee per kilobyte for a given target block confirmation count."""
        return await self.send("blockchain.estimatefee", [blocks])

    async def get_fee_histogram(self) -> Any:
        """Retrieves the mempool fee histogram."""
        return await self.send("mempool.get_fee_histogram")

    async def get_relay_fee(self) -> Any:
        """Retrieves the minimum relay fee enforced by the server."""
        return await self.send("blockchain.relayfee")

    async def get_donation_address(self) -> Any:
        """Retrieves the server donation address, if supported."""
        return await self.send("server.donation_address")

    async def server_version(self, client_name: str = "ZyCoin", protocol_version: str = "1.4") -> Any:
        """Negotiates protocol and client version with the server."""
        return await self.send("server.version", [client_name, protocol_version])

    async def ping(self) -> Any:
        """Sends a keepalive ping to the server."""
        return await self.send("server.ping")