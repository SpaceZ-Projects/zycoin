import asyncio
import hashlib
import inspect
import logging
import math
import re
import struct
from collections import OrderedDict
from typing import Any

import grpc
import ecdsa

from .. import crypto
from ..coin_loader import CoinConfig, LightwalletdServer
from ..transaction import Transaction, deserialize, script_GetOp
from .api import ClientAPIMixin, ClientCapabilityError
from .events import ClientEventEmitter
from .lightwalletd_proto import service_pb2, service_pb2_grpc


logger = logging.getLogger(__name__)
_BRANCH_ID = re.compile(r"^(?:0x)?[0-9a-fA-F]{8}$")
_SAPLING_VERSION_GROUP_ID = 0x892F2085


class LightwalletdRpcError(ConnectionError):
    def __init__(self, method: str, code: grpc.StatusCode, details: str):
        self.method = method
        self.code = code
        self.details = details
        super().__init__(f"Lightwalletd {method} failed ({code.name}): {details}")


class LightwalletdDataError(ValueError):
    """Raised when a Lightwalletd response is malformed or inconsistent."""


class UnsupportedTransactionError(ValueError):
    """Raised when a transaction format is outside ZyCoin's ZEC scope."""


class FeeUnavailableError(RuntimeError):
    """Raised when a ZIP-317 fee cannot be obtained from the server."""


class LightwalletdClient(ClientAPIMixin, ClientEventEmitter):
    """Async Lightwalletd client for explicitly selected ZEC networks."""

    protocol = "lightwalletd"

    def __init__(
        self,
        coin: CoinConfig,
        timeout: float = 15.0,
        *,
        network: str = "mainnet",
    ):
        if coin.ID != "zec":
            raise ValueError(
                f"Lightwalletd support is not enabled for coin '{coin.ID}'"
            )
        if not isinstance(network, str) or network.casefold() not in {
            "mainnet",
            "testnet",
        }:
            raise ValueError("network must be 'mainnet' or 'testnet'")
        network = network.casefold()
        servers = (
            coin.LIGHTWALLETD_SERVERS
            if network == "mainnet"
            else coin.LIGHTWALLETD_TESTNET_SERVERS
        )
        if not servers:
            raise ValueError(
                f"ZEC has no configured Lightwalletd {network} servers"
            )
        if timeout <= 0:
            raise ValueError("timeout must be positive")

        self.coin = coin
        self.network = network
        self._init_event_emitter(coin, network)
        self._servers = servers
        self.timeout = timeout
        self.height = 0
        self.base_url: str | None = None
        self.on_status = None
        self.on_block_events = None
        self.on_address_events = None
        self._channel = None
        self._stub = None
        self._connected = False
        self._status: str | None = None
        self._connect_lock = asyncio.Lock()
        self._block_sync_lock = asyncio.Lock()
        self._info = None
        self._latest = None
        self._last_processed_height: int | None = None
        self._event_task: asyncio.Task | None = None
        self._mempool_call = None
        self._seen_mempool_transactions: OrderedDict[str, None] = OrderedDict()
        self._mempool_cache_size = 10000
        self._stream_backoff_initial = 0.5
        self._stream_backoff_max = 30.0
        self._legacy_events_enabled = False
        self._headers_subscribed = False
        self._subscribed_addresses: set[str] = set()
        self._seen_address_transactions: OrderedDict[
            tuple[str, str, bool], None
        ] = OrderedDict()
        self._previous_output_addresses: OrderedDict[
            tuple[str, int], str | None
        ] = OrderedDict()
        self._address_event_cache_size = 10000
        self._previous_output_cache_size = 20000

    def is_connected(self) -> bool:
        return self._connected and self._channel is not None

    async def _notify_status(self, status: str) -> None:
        if status == self._status:
            return
        self._status = status
        await self.emit_event(
            "status",
            status=status,
            metadata={"source": "lightwalletd"},
        )
        if self.on_status is not None:
            try:
                result = self.on_status(status)
                if inspect.isawaitable(result):
                    await result
            except Exception:
                logger.exception("Lightwalletd status callback failed")

    @staticmethod
    def _target(server: LightwalletdServer) -> str:
        return f"{server.host}:{server.port}"

    @staticmethod
    def _rpc_error(method: str, error: grpc.aio.AioRpcError) -> LightwalletdRpcError:
        return LightwalletdRpcError(
            method,
            error.code(),
            error.details() or "no additional details",
        )

    async def _call_stub(self, stub, method: str, request):
        try:
            result = getattr(stub, method)(request, timeout=self.timeout)
            return await asyncio.wait_for(result, timeout=self.timeout)
        except grpc.aio.AioRpcError as exc:
            raise self._rpc_error(method, exc) from exc
        except asyncio.TimeoutError as exc:
            raise TimeoutError(f"Lightwalletd {method} timed out") from exc

    async def connect(self) -> None:
        async with self._connect_lock:
            if self.is_connected():
                return

            await self._notify_status("connecting")
            errors = []
            for server in self._servers:
                target = self._target(server)
                channel = None
                try:
                    if server.tls:
                        credentials = grpc.ssl_channel_credentials()
                        channel = grpc.aio.secure_channel(target, credentials)
                    else:
                        channel = grpc.aio.insecure_channel(target)

                    await asyncio.wait_for(
                        channel.channel_ready(),
                        timeout=self.timeout,
                    )
                    stub = service_pb2_grpc.CompactTxStreamerStub(channel)
                    info = await self._call_stub(
                        stub,
                        "GetLightdInfo",
                        service_pb2.Empty(),
                    )
                    self._validate_server_info(info, self.network)
                    latest = await self._call_stub(
                        stub,
                        "GetLatestBlock",
                        service_pb2.ChainSpec(),
                    )
                    normalized_latest = self._normalize_block(latest)

                    self._channel = channel
                    self._stub = stub
                    self.base_url = target
                    self._info = info
                    self._latest = normalized_latest
                    self.height = normalized_latest["height"]
                    self._connected = True
                    await self._notify_status("connected")
                    await self._start_event_listeners()
                    return
                except asyncio.CancelledError:
                    if channel is not None:
                        await channel.close()
                    raise
                except Exception as exc:
                    errors.append(exc)
                    if channel is not None:
                        await channel.close()
                    logger.warning(
                        "Unable to connect to Lightwalletd server %s: %s",
                        target,
                        exc,
                    )

            self._connected = False
            await self._notify_status("disconnected")
            raise ConnectionError(
                "Unable to connect to any configured Lightwalletd server"
            ) from (errors[-1] if errors else None)

    async def ensure_connected(self) -> None:
        if not self.is_connected():
            await self.connect()

    async def close(self) -> None:
        await self._stop_event_listeners()
        channel = self._channel
        self._connected = False
        self._channel = None
        self._stub = None
        self._info = None
        self._latest = None
        if channel is not None:
            try:
                await channel.close()
            finally:
                await self._notify_status("disconnected")
        else:
            await self._notify_status("disconnected")

    async def reconnect(self) -> None:
        await self.close()
        await self.connect()

    async def _start_event_listeners(self) -> None:
        if not (
            self._headers_subscribed
            or self._subscribed_addresses
            or self.has_event_listeners("block")
            or self.has_event_listeners("transaction")
            or self._legacy_events_enabled
            or (
                self.on_block_events is not None
                and not getattr(self, "_manager_legacy_callbacks", False)
            )
            or (
                self.on_address_events is not None
                and not getattr(self, "_manager_legacy_callbacks", False)
            )
        ):
            return

        try:
            latest = self._latest
            if latest is None:
                latest = await self.get_latest_block()
            if self._last_processed_height is None:
                if self._wants_block_events():
                    await self._publish_block(
                        latest,
                        initial_sync=True,
                    )
                self._last_processed_height = latest["height"]
            else:
                await self._sync_blocks_to(latest["height"])
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Initial Lightwalletd event synchronization failed")
            await self._notify_status("error")

        if self._event_task is None or self._event_task.done():
            self._event_task = asyncio.create_task(
                self._event_stream_loop(),
                name=f"lightwalletd-events-{self.coin.ID}-{self.network}",
            )

    def _wants_block_events(self) -> bool:
        return (
            self._headers_subscribed
            or self.has_event_listeners("block")
            or (
                self.on_block_events is not None
                and not getattr(self, "_manager_legacy_callbacks", False)
            )
        )

    def _wants_streams(self) -> bool:
        return (
            self._headers_subscribed
            or bool(self._subscribed_addresses)
            or self.has_event_listeners("block")
            or self.has_event_listeners("transaction")
            or self._legacy_events_enabled
            or (
                self.on_block_events is not None
                and not getattr(self, "_manager_legacy_callbacks", False)
            )
            or (
                self.on_address_events is not None
                and not getattr(self, "_manager_legacy_callbacks", False)
            )
        )

    async def _stop_event_listeners_if_idle(self) -> None:
        if not self._wants_streams():
            await self._stop_event_listeners()

    async def _stop_event_listeners(self) -> None:
        call = self._mempool_call
        self._mempool_call = None
        cancel = getattr(call, "cancel", None)
        if callable(cancel):
            try:
                cancel()
            except Exception:
                logger.exception("Failed to cancel Lightwalletd mempool stream")

        task = self._event_task
        self._event_task = None
        if task is not None and task is not asyncio.current_task():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def subscribe_headers(self) -> dict[str, Any]:
        """Enable client-side block notifications from Lightwalletd streams."""
        self._headers_subscribed = True
        await self.ensure_connected()
        if self._event_task is None or self._event_task.done():
            await self.get_latest_block()
        await self._start_event_listeners()
        return dict(self._latest or await self.get_latest_block())

    async def unsubscribe_headers(self) -> None:
        """Disable block notifications without disrupting other subscriptions."""
        self._headers_subscribed = False
        await self._stop_event_listeners_if_idle()

    async def subscribe_address(self, address: str) -> dict[str, Any]:
        """Subscribe to client-filtered transparent transaction notifications."""
        self._validate_address(address)
        if address not in self._subscribed_addresses:
            self._previous_output_addresses.clear()
        self._subscribed_addresses.add(address)
        await self.ensure_connected()
        if self._event_task is None or self._event_task.done():
            await self.get_latest_block()
        await self._start_event_listeners()
        return {"address": address, "subscription": "client-side"}

    async def unsubscribe_address(self, address: str) -> None:
        """Remove an address from client-side transaction filtering."""
        self._validate_address(address)
        self._subscribed_addresses.discard(address)
        self._previous_output_addresses.clear()
        await self._stop_event_listeners_if_idle()

    async def _discard_stream_connection(self) -> None:
        call = self._mempool_call
        self._mempool_call = None
        cancel = getattr(call, "cancel", None)
        if callable(cancel):
            try:
                cancel()
            except Exception:
                logger.exception("Failed to cancel Lightwalletd mempool stream")
        channel = self._channel
        self._channel = None
        self._stub = None
        self._info = None
        self._latest = None
        self.base_url = None
        self._connected = False
        if channel is not None:
            try:
                await channel.close()
            except Exception:
                logger.exception("Failed to close disconnected Lightwalletd channel")
        await self._notify_status("disconnected")

    @staticmethod
    def _normalize_compact_block(block) -> dict[str, Any]:
        height = getattr(block, "height", None)
        block_hash = getattr(block, "hash", None)
        if (
            isinstance(height, bool)
            or not isinstance(height, int)
            or height < 0
            or not isinstance(block_hash, bytes)
            or len(block_hash) not in (0, 32)
        ):
            raise LightwalletdDataError(
                "Lightwalletd returned a malformed compact block"
            )
        normalized = {"height": height}
        if block_hash:
            normalized["hash"] = block_hash[::-1].hex()
        block_time = getattr(block, "time", 0)
        if isinstance(block_time, int) and not isinstance(block_time, bool) and block_time > 0:
            normalized["time"] = block_time
        previous_hash = getattr(block, "prevHash", b"")
        if isinstance(previous_hash, bytes) and len(previous_hash) == 32:
            normalized["previous_hash"] = previous_hash[::-1].hex()
        return normalized

    async def _publish_block(
        self,
        block: dict[str, Any],
        *,
        initial_sync: bool = False,
    ) -> None:
        if not initial_sync:
            compact_block = block.get("_compact_block")
            if compact_block is not None:
                await self._process_confirmed_block(compact_block, block["height"])

        public_block = {
            key: value
            for key, value in block.items()
            if key != "_compact_block"
        }
        if not self._wants_block_events():
            return
        metadata = {
            "source": "lightwalletd",
            "initial_sync": initial_sync,
        }
        await self.emit_event(
            "block",
            block=public_block,
            metadata=metadata,
        )
        if (
            self.on_block_events is not None
            and isinstance(public_block.get("hash"), str)
        ):
            try:
                result = self.on_block_events({
                    "block": {
                        "hash": public_block.get("hash"),
                        "coin": self.coin.ID,
                    }
                })
                if inspect.isawaitable(result):
                    await result
            except Exception:
                logger.exception("Lightwalletd block callback failed")

    async def _stream_block_range(
        self,
        start_height: int,
        end_height: int,
        *,
        recover_gaps: bool = True,
    ) -> None:
        if start_height > end_height:
            return
        if self._stub is None:
            raise ConnectionError("Lightwalletd is not connected")
        request = service_pb2.BlockRange(
            start=service_pb2.BlockID(height=start_height),
            end=service_pb2.BlockID(height=end_height),
            poolTypes=[service_pb2.TRANSPARENT],
        )
        stream = self._stub.GetBlockRange(request, timeout=self.timeout)
        try:
            async for response in stream:
                block = self._normalize_compact_block(response)
                block["_compact_block"] = response
                height = block["height"]
                if height > end_height:
                    raise LightwalletdDataError(
                        "Lightwalletd returned a block outside the requested range"
                    )
                if height <= (self._last_processed_height or -1):
                    continue
                expected = (
                    0
                    if self._last_processed_height is None
                    else self._last_processed_height + 1
                )
                if height > expected:
                    if not recover_gaps:
                        raise LightwalletdDataError(
                            f"Lightwalletd block range has a gap at height {expected}"
                        )
                    await self._stream_block_range(
                        expected,
                        height - 1,
                        recover_gaps=False,
                    )
                if self._last_processed_height is not None and height <= self._last_processed_height:
                    continue
                if (
                    self._last_processed_height is not None
                    and height != self._last_processed_height + 1
                ):
                    raise LightwalletdDataError(
                        f"Lightwalletd block range skipped height "
                        f"{self._last_processed_height + 1}"
                    )
                await self._publish_block(block)
                self._last_processed_height = height
        except asyncio.CancelledError:
            cancel = getattr(stream, "cancel", None)
            if callable(cancel):
                cancel()
            raise
        except grpc.aio.AioRpcError as exc:
            raise self._rpc_error("GetBlockRange", exc) from exc

        if (
            recover_gaps
            and self._last_processed_height is not None
            and self._last_processed_height < end_height
        ):
            await self._stream_block_range(
                self._last_processed_height + 1,
                end_height,
                recover_gaps=False,
            )
        if (
            self._last_processed_height is not None
            and self._last_processed_height < end_height
        ):
            raise LightwalletdDataError(
                f"Lightwalletd did not return block height "
                f"{self._last_processed_height + 1}"
            )

    async def _sync_blocks_to(self, height: int) -> None:
        async with self._block_sync_lock:
            if (
                self._last_processed_height is None
                or height <= self._last_processed_height
            ):
                return
            await self._stream_block_range(
                self._last_processed_height + 1,
                height,
            )
            self._last_processed_height = height

    def _subscribed_address_scripts(self) -> dict[str, str]:
        return {
            address: crypto.address_to_script(address, self.coin)
            for address in tuple(self._subscribed_addresses)
        }

    async def _address_for_prevout(
        self,
        txid: str,
        output_index: int,
        address_scripts: dict[str, str],
    ) -> str | None:
        key = (txid, output_index)
        if key in self._previous_output_addresses:
            address = self._previous_output_addresses[key]
            self._previous_output_addresses.move_to_end(key)
            return address if address in address_scripts else None

        try:
            response = await self._get_raw_transaction(txid)
            raw = getattr(response, "data", None)
            if (
                not isinstance(raw, bytes)
                or not raw
                or self._transaction_id(raw) != txid
                or self._transaction_version(raw) not in (1, 2, 3, 4)
            ):
                return None
            previous = deserialize(raw.hex(), self.coin)
            outputs = previous["outputs"]
            if output_index >= len(outputs):
                return None
            script = outputs[output_index].get("scriptPubKey")
            address = next(
                (
                    candidate
                    for candidate, expected_script in address_scripts.items()
                    if script == expected_script
                ),
                None,
            )
        except asyncio.CancelledError:
            raise
        except (
            LightwalletdRpcError,
            LightwalletdDataError,
            UnsupportedTransactionError,
            TypeError,
            ValueError,
            IndexError,
            struct.error,
        ):
            logger.debug(
                "Unable to resolve transparent input %s:%d for address filtering",
                txid,
                output_index,
                exc_info=True,
            )
            return None

        self._previous_output_addresses[key] = address
        if len(self._previous_output_addresses) > self._previous_output_cache_size:
            self._previous_output_addresses.popitem(last=False)
        return address

    async def _matching_subscribed_addresses(
        self,
        *,
        output_scripts: list[str],
        inputs: list[tuple[str, int]],
    ) -> set[str]:
        address_scripts = self._subscribed_address_scripts()
        if not address_scripts:
            return set()
        matching = {
            address
            for address, script in address_scripts.items()
            if script in output_scripts
        }
        for txid, output_index in inputs:
            address = await self._address_for_prevout(
                txid,
                output_index,
                address_scripts,
            )
            if address is not None:
                matching.add(address)
        return matching

    async def _notify_address_transaction(
        self,
        address: str,
        txid: str,
        *,
        confirmed: bool,
        height: int | None = None,
        raw_transaction: str | None = None,
    ) -> None:
        key = (txid, address, confirmed)
        if key in self._seen_address_transactions:
            self._seen_address_transactions.move_to_end(key)
            return
        self._seen_address_transactions[key] = None
        if len(self._seen_address_transactions) > self._address_event_cache_size:
            self._seen_address_transactions.popitem(last=False)

        transaction = {
            "txid": txid,
            "address": address,
            "confirmed": confirmed,
        }
        if height is not None:
            transaction["height"] = height
        if raw_transaction is not None:
            transaction["raw_transaction"] = raw_transaction
        await self.emit_event(
            "transaction",
            transaction=transaction,
            metadata={
                "source": "lightwalletd",
                "subscription": "client-side-address-filter",
            },
        )
        if self.on_address_events is not None:
            try:
                result = self.on_address_events({
                    "tx": {
                        "address": address,
                        "txid": txid,
                    }
                })
                if inspect.isawaitable(result):
                    await result
            except Exception:
                logger.exception("Lightwalletd address callback failed")

    async def _process_confirmed_transaction(
        self,
        compact_transaction,
        height: int,
    ) -> None:
        txid_bytes = getattr(compact_transaction, "txid", None)
        if not isinstance(txid_bytes, bytes) or len(txid_bytes) != 32:
            return
        txid = txid_bytes[::-1].hex()
        output_scripts = [
            output.scriptPubKey.hex()
            for output in getattr(compact_transaction, "vout", ())
            if isinstance(getattr(output, "scriptPubKey", None), bytes)
        ]
        inputs = []
        for txin in getattr(compact_transaction, "vin", ()):
            prev_txid = getattr(txin, "prevoutTxid", None)
            prev_index = getattr(txin, "prevoutIndex", None)
            if (
                isinstance(prev_txid, bytes)
                and len(prev_txid) == 32
                and isinstance(prev_index, int)
                and not isinstance(prev_index, bool)
                and prev_index >= 0
            ):
                inputs.append((prev_txid[::-1].hex(), prev_index))

        if self._subscribed_addresses:
            matches = await self._matching_subscribed_addresses(
                output_scripts=output_scripts,
                inputs=inputs,
            )
            for address in sorted(matches):
                await self._notify_address_transaction(
                    address,
                    txid,
                    confirmed=True,
                    height=height,
                )
        elif self.has_event_listeners("transaction"):
            await self.emit_event(
                "transaction",
                transaction={
                    "txid": txid,
                    "confirmed": True,
                    "height": height,
                },
                metadata={
                    "source": "lightwalletd",
                    "stream": "confirmed-block",
                },
            )

    async def _process_confirmed_block(self, block, height: int) -> None:
        for compact_transaction in getattr(block, "vtx", ()):
            try:
                await self._process_confirmed_transaction(
                    compact_transaction,
                    height,
                )
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception(
                    "Unable to filter Lightwalletd confirmed transaction"
                )

    async def _transaction_addresses(self, raw: bytes) -> set[str]:
        if not self._subscribed_addresses:
            return set()
        version = self._transaction_version(raw)
        if version not in (1, 2, 3, 4):
            return set()
        try:
            parsed = deserialize(raw.hex(), self.coin)
        except (TypeError, ValueError, IndexError, struct.error):
            return set()
        output_scripts = [
            output.get("scriptPubKey")
            for output in parsed["outputs"]
            if isinstance(output.get("scriptPubKey"), str)
        ]
        inputs = [
            (txin["prevout_hash"], txin["prevout_n"])
            for txin in parsed["inputs"]
            if txin.get("type") != "coinbase"
            and isinstance(txin.get("prevout_hash"), str)
            and isinstance(txin.get("prevout_n"), int)
        ]
        return await self._matching_subscribed_addresses(
            output_scripts=output_scripts,
            inputs=inputs,
        )

    async def _handle_mempool_transaction(self, response) -> None:
        raw = getattr(response, "data", None)
        if not isinstance(raw, bytes) or not raw:
            raise LightwalletdDataError(
                "Lightwalletd returned an empty mempool transaction"
            )
        txid = self._transaction_id(raw)
        if txid in self._seen_mempool_transactions:
            self._seen_mempool_transactions.move_to_end(txid)
            return
        self._seen_mempool_transactions[txid] = None
        if len(self._seen_mempool_transactions) > self._mempool_cache_size:
            self._seen_mempool_transactions.popitem(last=False)

        stream_height = getattr(response, "height", None)
        if self._subscribed_addresses:
            try:
                addresses = await self._transaction_addresses(raw)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception(
                    "Unable to filter Lightwalletd mempool transaction"
                )
                addresses = set()
            for address in sorted(addresses):
                await self._notify_address_transaction(
                    address,
                    txid,
                    confirmed=False,
                    raw_transaction=raw.hex(),
                )
            return

        transaction = {
            "txid": txid,
            "raw_transaction": raw.hex(),
            "confirmed": False,
        }
        metadata = {"source": "lightwalletd", "stream": "mempool"}
        if isinstance(stream_height, int) and not isinstance(stream_height, bool):
            metadata["stream_height"] = stream_height
        await self.emit_event("transaction", transaction=transaction, metadata=metadata)

    async def _event_stream_loop(self) -> None:
        delay = self._stream_backoff_initial
        while self._event_task is asyncio.current_task():
            try:
                await self.ensure_connected()
                if self._stub is None:
                    raise ConnectionError("Lightwalletd is not connected")
                call = self._stub.GetMempoolStream(service_pb2.Empty())
                self._mempool_call = call
                async for response in call:
                    try:
                        await self._handle_mempool_transaction(response)
                    except LightwalletdDataError:
                        logger.exception(
                            "Ignoring malformed Lightwalletd mempool transaction"
                        )
                self._mempool_call = None
                previous_height = self._last_processed_height
                latest = await self.get_latest_block()
                await self._sync_blocks_to(latest["height"])
                if self._last_processed_height != previous_height:
                    delay = self._stream_backoff_initial
                else:
                    await asyncio.sleep(delay)
                    delay = min(delay * 2, self._stream_backoff_max)
            except asyncio.CancelledError:
                call = self._mempool_call
                self._mempool_call = None
                cancel = getattr(call, "cancel", None)
                if callable(cancel):
                    cancel()
                raise
            except LightwalletdRpcError as exc:
                if exc.code == grpc.StatusCode.UNIMPLEMENTED:
                    logger.warning(
                        "Lightwalletd server does not support %s",
                        exc.method,
                    )
                    self._mempool_call = None
                    await self._notify_status("error")
                    return
                logger.warning("Lightwalletd event stream failed: %s", exc)
                await self._discard_stream_connection()
                await asyncio.sleep(delay)
                delay = min(delay * 2, self._stream_backoff_max)
            except grpc.aio.AioRpcError as exc:
                error = self._rpc_error("GetMempoolStream", exc)
                if error.code == grpc.StatusCode.UNIMPLEMENTED:
                    logger.warning(
                        "Lightwalletd server does not support GetMempoolStream"
                    )
                    self._mempool_call = None
                    await self._notify_status("error")
                    return
                logger.warning("Lightwalletd event stream failed: %s", error)
                await self._discard_stream_connection()
                await asyncio.sleep(delay)
                delay = min(delay * 2, self._stream_backoff_max)
            except Exception:
                logger.exception("Lightwalletd event stream failed")
                await self._discard_stream_connection()
                await asyncio.sleep(delay)
                delay = min(delay * 2, self._stream_backoff_max)

    @staticmethod
    def _validate_server_info(info, network: str = "mainnet") -> None:
        expected_chain = {"mainnet": "main", "testnet": "test"}[network]
        if getattr(info, "chainName", "").casefold() != expected_chain:
            raise ValueError(
                f"Lightwalletd server is not on Zcash {network}"
            )
        if getattr(info, "taddrSupport", None) is not True:
            raise ValueError(
                "Lightwalletd server does not support transparent addresses"
            )
        LightwalletdClient._parse_branch_id(
            getattr(info, "consensusBranchId", "")
        )
        for field in ("blockHeight", "upgradeHeight"):
            value = getattr(info, field, None)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise LightwalletdDataError(
                    f"Lightwalletd returned an invalid {field}"
                )

    @staticmethod
    def _parse_branch_id(value: str) -> int:
        if not isinstance(value, str) or not _BRANCH_ID.fullmatch(value):
            raise LightwalletdDataError(
                "Lightwalletd returned a malformed consensus branch ID"
            )
        return int(value.removeprefix("0x"), 16)

    @staticmethod
    def _normalize_block(block) -> dict[str, Any]:
        height = getattr(block, "height", None)
        block_hash = getattr(block, "hash", None)
        if (
            isinstance(height, bool)
            or not isinstance(height, int)
            or height < 0
            or not isinstance(block_hash, bytes)
            or len(block_hash) != 32
        ):
            raise LightwalletdDataError(
                "Lightwalletd returned a malformed latest block"
            )
        return {"height": height, "hash": block_hash[::-1].hex()}

    def _validate_address(self, address: str) -> None:
        self._require_mainnet_wallet()
        try:
            address_type, _ = crypto.b58_address_to_hash160(address, self.coin)
        except (TypeError, ValueError) as exc:
            raise ValueError("A valid ZEC mainnet transparent address is required") from exc
        if address_type != self.coin.ADDRTYPE_P2PKH:
            raise ValueError("Only ZEC P2PKH transparent addresses are supported")

    def _require_mainnet_wallet(self) -> None:
        if self.network != "mainnet":
            raise ClientCapabilityError(
                "ZEC testnet wallet operations are unavailable until testnet "
                "address and transaction parameters are configured"
            )

    async def _rpc(self, method: str, request):
        await self.ensure_connected()
        try:
            return await self._call_stub(self._stub, method, request)
        except LightwalletdRpcError as exc:
            if exc.code in (
                grpc.StatusCode.UNAVAILABLE,
                grpc.StatusCode.DEADLINE_EXCEEDED,
                grpc.StatusCode.CANCELLED,
            ):
                self._connected = False
                await self._notify_status("disconnected")
            raise
        except TimeoutError:
            self._connected = False
            await self._notify_status("disconnected")
            raise

    async def server_version(self):
        info = await self._rpc("GetLightdInfo", service_pb2.Empty())
        self._validate_server_info(info, self.network)
        self._info = info
        return info

    async def get_latest_block(self) -> dict[str, Any]:
        block = await self._rpc(
            "GetLatestBlock",
            service_pb2.ChainSpec(),
        )
        normalized = self._normalize_block(block)
        self._latest = normalized
        self.height = normalized["height"]
        return dict(normalized)

    async def get_consensus_branch_id(self, target_height: int | None = None) -> int:
        self._require_mainnet_wallet()
        info = await self.server_version()
        latest = await self.get_latest_block()
        if info.blockHeight != latest["height"]:
            raise ValueError(
                "Lightwalletd reported inconsistent heights while selecting "
                "the consensus branch ID"
            )
        inclusion_height = latest["height"] + 1
        if target_height is not None and target_height != inclusion_height:
            raise ValueError(
                "ZEC v4 signing is limited to the next block because the server "
                "does not provide a future consensus schedule"
            )
        upgrade_height = info.upgradeHeight
        if upgrade_height and inclusion_height >= upgrade_height:
            raise ValueError(
                "Cannot select a safe consensus branch ID across the scheduled "
                f"network upgrade {info.upgradeName!r} at height {upgrade_height}"
            )
        return self._parse_branch_id(info.consensusBranchId)

    async def sign_transaction(
        self,
        transaction: Transaction,
        keypairs,
        target_height: int | None = None,
    ) -> Transaction:
        self._require_mainnet_wallet()
        self._validate_zec_v4_transaction(transaction, require_signable=True)
        branch_id = await self.get_consensus_branch_id(target_height)
        transaction.sign(keypairs, branch_id=branch_id)
        return transaction

    @staticmethod
    def _validate_zec_v4_transaction(
        transaction: Transaction,
        *,
        require_signable: bool = False,
    ) -> dict[str, Any]:
        if transaction.coin.ID != "zec":
            raise ValueError("Transaction is not configured for ZEC")
        try:
            data = transaction.deserialize()
        except (TypeError, ValueError, IndexError, struct.error) as exc:
            raise LightwalletdDataError(
                f"Invalid ZEC transaction: {exc}"
            ) from exc
        if (
            transaction.version != 4
            or transaction.overwintered is not True
            or transaction.versionGroupId != _SAPLING_VERSION_GROUP_ID
        ):
            raise UnsupportedTransactionError(
                "Only ZEC Overwintered v4 Sapling transactions are supported"
            )
        if (
            transaction.valueBalance != 0
            or transaction.shieldedSpends
            or transaction.shieldedOutputs
            or transaction.joinSplits
        ):
            raise UnsupportedTransactionError(
                "Shielded ZEC transaction components are not supported"
            )
        for output_type, address, _ in transaction.outputs():
            if output_type != crypto.TYPE_ADDRESS:
                raise UnsupportedTransactionError(
                    "ZEC transactions only support P2PKH outputs"
                )
            try:
                address_type, _ = crypto.b58_address_to_hash160(
                    address,
                    transaction.coin,
                )
            except ValueError as exc:
                raise LightwalletdDataError(
                    "ZEC transaction contains an invalid output address"
                ) from exc
            if address_type != transaction.coin.ADDRTYPE_P2PKH:
                raise UnsupportedTransactionError(
                    "ZEC transactions only support P2PKH outputs"
                )
        if require_signable:
            for txin in transaction.inputs():
                if txin.get("type") != "p2pkh":
                    raise UnsupportedTransactionError(
                        "ZEC signing only supports P2PKH inputs"
                    )
                if txin.get("previous_transaction_verified") is not True:
                    raise ValueError(
                        "ZEC inputs must be marked as verified against their "
                        "previous transaction"
                    )
        return data

    async def get_balance(self, address: str) -> dict[str, Any]:
        self._validate_address(address)
        response = await self._rpc(
            "GetTaddressBalance",
            service_pb2.AddressList(addresses=[address]),
        )
        value = getattr(response, "valueZat", None)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise LightwalletdDataError(
                "Lightwalletd returned an invalid transparent balance"
            )
        return {
            "valueZat": value,
            "confirmed": None,
            "unconfirmed": None,
        }

    @staticmethod
    def _normalize_utxo(reply, expected_address: str) -> dict[str, Any]:
        txid = getattr(reply, "txid", None)
        index = getattr(reply, "index", None)
        value = getattr(reply, "valueZat", None)
        script = getattr(reply, "script", None)
        height = getattr(reply, "height", None)
        address = getattr(reply, "address", None)
        if (
            not isinstance(txid, bytes)
            or len(txid) != 32
            or isinstance(index, bool)
            or not isinstance(index, int)
            or index < 0
            or isinstance(value, bool)
            or not isinstance(value, int)
            or value < 0
            or not isinstance(script, bytes)
            or isinstance(height, bool)
            or not isinstance(height, int)
            or height < 0
            or address != expected_address
            or reply.HasField("pq")
        ):
            raise LightwalletdDataError(
                "Lightwalletd returned a malformed or unsupported UTXO"
            )
        return {
            "tx_hash": txid[::-1].hex(),
            "tx_pos": index,
            "value": value,
            "height": height,
            "address": address,
            "script": script.hex(),
            "previous_transaction_verified": False,
        }

    async def get_address_utxos(
        self,
        address: str,
        start_height: int = 0,
        max_entries: int = 0,
    ) -> list[dict[str, Any]]:
        self._validate_address(address)
        if (
            isinstance(start_height, bool)
            or not isinstance(start_height, int)
            or start_height < 0
            or isinstance(max_entries, bool)
            or not isinstance(max_entries, int)
            or max_entries < 0
        ):
            raise ValueError("start_height and max_entries must be non-negative integers")
        response = await self._rpc(
            "GetAddressUtxos",
            service_pb2.GetAddressUtxosArg(
                addresses=[address],
                startHeight=start_height,
                maxEntries=max_entries,
            ),
        )
        return [
            self._normalize_utxo(reply, address)
            for reply in response.addressUtxos
        ]

    async def get_address_utxos_stream(
        self,
        address: str,
        start_height: int = 0,
        max_entries: int = 0,
    ):
        self._validate_address(address)
        if (
            isinstance(start_height, bool)
            or not isinstance(start_height, int)
            or start_height < 0
            or isinstance(max_entries, bool)
            or not isinstance(max_entries, int)
            or max_entries < 0
        ):
            raise ValueError("start_height and max_entries must be non-negative integers")
        await self.ensure_connected()
        request = service_pb2.GetAddressUtxosArg(
            addresses=[address],
            startHeight=start_height,
            maxEntries=max_entries,
        )
        try:
            stream = self._stub.GetAddressUtxosStream(
                request,
                timeout=self.timeout,
            )
            async for reply in stream:
                yield self._normalize_utxo(reply, address)
        except grpc.aio.AioRpcError as exc:
            error = self._rpc_error("GetAddressUtxosStream", exc)
            if error.code in (
                grpc.StatusCode.UNAVAILABLE,
                grpc.StatusCode.DEADLINE_EXCEEDED,
                grpc.StatusCode.CANCELLED,
            ):
                self._connected = False
                await self._notify_status("disconnected")
            raise error from exc

    async def _get_raw_transaction(self, txid: str):
        if not isinstance(txid, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", txid):
            raise ValueError("txid must be 32-byte hexadecimal display order")
        return await self._rpc(
            "GetTransaction",
            service_pb2.TxFilter(hash=bytes.fromhex(txid)[::-1]),
        )

    @staticmethod
    def _transaction_id(raw: bytes) -> str:
        return hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()

    @staticmethod
    def _transaction_version(raw: bytes) -> int:
        if len(raw) < 4:
            raise LightwalletdDataError("Lightwalletd returned a truncated transaction")
        header = int.from_bytes(raw[:4], "little")
        return header & 0x7FFFFFFF

    async def _verified_previous_transaction(
        self,
        utxo: dict[str, Any],
    ) -> dict[str, Any]:
        response = await self._get_raw_transaction(utxo["tx_hash"])
        raw = getattr(response, "data", None)
        if not isinstance(raw, bytes) or not raw:
            raise LightwalletdDataError(
                "Lightwalletd returned an empty previous transaction"
            )
        version = self._transaction_version(raw)
        if version not in (1, 2, 3, 4):
            raise UnsupportedTransactionError(
                f"Cannot verify a ZEC v{version} previous transaction with the "
                "supported v4 transaction parser"
            )
        if self._transaction_id(raw) != utxo["tx_hash"]:
            raise LightwalletdDataError(
                "Previous transaction ID does not match the reported UTXO"
            )
        try:
            parsed = deserialize(raw.hex(), self.coin)
        except (TypeError, ValueError, IndexError, struct.error) as exc:
            raise LightwalletdDataError(
                f"Previous transaction is malformed: {exc}"
            ) from exc
        outputs = parsed["outputs"]
        output_index = utxo["tx_pos"]
        if output_index >= len(outputs):
            raise LightwalletdDataError(
                "Reported UTXO output index is absent from its previous transaction"
            )
        output = outputs[output_index]
        expected_script = crypto.address_to_script(utxo["address"], self.coin)
        if (
            output["value"] != utxo["value"]
            or output["scriptPubKey"] != utxo["script"]
            or output["scriptPubKey"] != expected_script
            or output["type"] != crypto.TYPE_ADDRESS
            or output["address"] != utxo["address"]
        ):
            raise LightwalletdDataError(
                "Reported UTXO does not match its previous transaction output"
            )
        return {
            **utxo,
            "previous_transaction_verified": True,
            "previous_transaction": raw.hex(),
        }

    async def get_listunspent(self, address: str) -> list[dict[str, Any]]:
        utxos = await self.get_address_utxos(address)
        return list(
            await asyncio.gather(
                *(self._verified_previous_transaction(utxo) for utxo in utxos)
            )
        )

    async def get_history(
        self,
        address: str,
        start_height: int = 0,
    ) -> list[dict[str, Any]]:
        self._validate_address(address)
        if isinstance(start_height, bool) or not isinstance(start_height, int) or start_height < 0:
            raise ValueError("start_height must be a non-negative integer")
        latest = await self.get_latest_block()
        if start_height > latest["height"]:
            return []
        request = service_pb2.TransparentAddressBlockFilter(
            address=address,
            range=service_pb2.BlockRange(
                start=service_pb2.BlockID(height=start_height),
                end=service_pb2.BlockID(height=latest["height"]),
            ),
        )
        await self.ensure_connected()
        try:
            stream = self._stub.GetTaddressTransactions(
                request,
                timeout=self.timeout,
            )
            history = {}
            async for response in stream:
                raw = getattr(response, "data", None)
                height = getattr(response, "height", None)
                if not isinstance(raw, bytes) or not raw:
                    raise LightwalletdDataError(
                        "Lightwalletd returned an empty history transaction"
                    )
                version = self._transaction_version(raw)
                if version not in (1, 2, 3, 4):
                    raise UnsupportedTransactionError(
                        f"ZEC v{version} transaction history parsing is unsupported"
                    )
                if isinstance(height, bool) or not isinstance(height, int) or height < 0:
                    raise LightwalletdDataError(
                        "Lightwalletd returned an invalid transaction height"
                    )
                try:
                    deserialize(raw.hex(), self.coin)
                except (TypeError, ValueError, IndexError, struct.error) as exc:
                    raise LightwalletdDataError(
                        f"Lightwalletd returned an invalid ZEC transaction: {exc}"
                    ) from exc
                txid = self._transaction_id(raw)
                history[txid] = {"tx_hash": txid, "height": height}
            return sorted(
                history.values(),
                key=lambda entry: (entry["height"], entry["tx_hash"]),
            )
        except grpc.aio.AioRpcError as exc:
            error = self._rpc_error("GetTaddressTransactions", exc)
            if error.code in (
                grpc.StatusCode.UNAVAILABLE,
                grpc.StatusCode.DEADLINE_EXCEEDED,
                grpc.StatusCode.CANCELLED,
            ):
                self._connected = False
                await self._notify_status("disconnected")
            raise error from exc

    async def get_transaction(self, txid: str, verbose: bool = True) -> dict[str, Any]:
        self._require_mainnet_wallet()
        response = await self._get_raw_transaction(txid)
        raw = getattr(response, "data", None)
        if not isinstance(raw, bytes) or not raw:
            raise LightwalletdDataError("Lightwalletd returned an empty transaction")
        version = self._transaction_version(raw)
        if version not in (1, 2, 3, 4):
            raise UnsupportedTransactionError(
                f"ZEC v{version} transaction retrieval parsing is unsupported"
            )
        try:
            deserialize(raw.hex(), self.coin)
        except (TypeError, ValueError, IndexError, struct.error) as exc:
            raise LightwalletdDataError(
                f"Retrieved transaction is malformed: {exc}"
            ) from exc
        if self._transaction_id(raw) != txid.lower():
            raise LightwalletdDataError(
                "Retrieved transaction ID does not match the requested ID"
            )
        return {
            "tx_hash": txid.lower(),
            "height": response.height,
            "hex": raw.hex(),
        }

    async def broadcast(self, tx_hex: str) -> str:
        self._require_mainnet_wallet()
        if not isinstance(tx_hex, str) or not tx_hex:
            raise ValueError("Transaction hex must be a non-empty string")
        try:
            raw = bytes.fromhex(tx_hex)
        except ValueError as exc:
            raise ValueError("Transaction hex is malformed") from exc
        if self._transaction_version(raw) != 4:
            raise UnsupportedTransactionError(
                "Only ZEC v4 transactions can be broadcast by this client"
            )
        transaction = Transaction(tx_hex, coin=self.coin)
        await self._verify_broadcast_transaction(transaction)
        response = await self._rpc(
            "SendTransaction",
            service_pb2.RawTransaction(data=raw),
        )
        if response.errorCode:
            raise RuntimeError(
                f"Lightwalletd rejected the transaction "
                f"({response.errorCode}): {response.errorMessage}"
            )
        return self._transaction_id(raw)

    async def _verify_broadcast_transaction(
        self,
        transaction: Transaction,
    ) -> None:
        self._validate_zec_v4_transaction(transaction)
        if not transaction.inputs() or not transaction.outputs():
            raise ValueError("ZEC broadcast requires inputs and outputs")

        parsed_inputs = []
        for txin in transaction.inputs():
            if txin.get("type") == "coinbase":
                raise UnsupportedTransactionError(
                    "Coinbase inputs cannot be broadcast as wallet spends"
                )
            try:
                script_sig = bytes.fromhex(txin.get("scriptSig", ""))
                operations = list(script_GetOp(script_sig))
            except (TypeError, ValueError, IndexError, struct.error) as exc:
                raise LightwalletdDataError(
                    "ZEC input scriptSig is malformed"
                ) from exc
            if (
                len(operations) != 2
                or not isinstance(operations[0][1], bytes)
                or not isinstance(operations[1][1], bytes)
            ):
                raise UnsupportedTransactionError(
                    "ZEC broadcast only supports standard P2PKH input scripts"
                )
            signature_with_type = operations[0][1]
            public_key = operations[1][1]
            if (
                len(signature_with_type) < 2
                or signature_with_type[-1] != 1
                or len(public_key) not in (33, 65)
            ):
                raise UnsupportedTransactionError(
                    "ZEC input must contain a P2PKH SIGHASH_ALL signature"
                )

            previous = await self.get_transaction(txin["prevout_hash"])
            previous_data = deserialize(previous["hex"], self.coin)
            output_index = txin["prevout_n"]
            if output_index >= len(previous_data["outputs"]):
                raise LightwalletdDataError(
                    "ZEC input refers to a missing previous output"
                )
            previous_output = previous_data["outputs"][output_index]
            public_key_hex = public_key.hex()
            derived_address = crypto.public_key_to_p2pkh(
                public_key,
                self.coin,
            )
            if (
                previous_output["type"] != crypto.TYPE_ADDRESS
                or previous_output["address"] != derived_address
                or previous_output["scriptPubKey"]
                != crypto.address_to_script(derived_address, self.coin)
            ):
                raise LightwalletdDataError(
                    "ZEC input public key does not own its previous P2PKH output"
                )
            parsed_inputs.append({
                **txin,
                "type": "p2pkh",
                "num_sig": 1,
                "x_pubkeys": [public_key_hex],
                "pubkeys": [public_key_hex],
                "signatures": [signature_with_type.hex()],
                "address": derived_address,
                "value": previous_output["value"],
                "previous_transaction_verified": True,
            })

        transaction._inputs = parsed_inputs
        branch_id = await self.get_consensus_branch_id()
        for index, txin in enumerate(parsed_inputs):
            try:
                verifier = ecdsa.VerifyingKey.from_string(
                    bytes.fromhex(txin["pubkeys"][0]),
                    curve=ecdsa.SECP256k1,
                )
                verifier.verify_digest(
                    bytes.fromhex(txin["signatures"][0][:-2]),
                    transaction.signature_hash(index, branch_id=branch_id),
                    sigdecode=ecdsa.util.sigdecode_der,
                )
            except (ecdsa.BadSignatureError, ValueError, AssertionError) as exc:
                raise LightwalletdDataError(
                    f"ZEC input {index} has an invalid ZIP-243 signature"
                ) from exc
        input_value = sum(txin["value"] for txin in parsed_inputs)
        output_value = sum(value for _, _, value in transaction.outputs())
        if input_value < output_value:
            raise LightwalletdDataError(
                "ZEC transaction outputs exceed the verified input value"
            )

    async def get_standard_fee(self) -> dict[str, int] | None:
        self._require_mainnet_wallet()
        try:
            response = await self._rpc(
                "GetStandardFee",
                service_pb2.Empty(),
            )
        except LightwalletdRpcError as exc:
            if exc.code == grpc.StatusCode.UNIMPLEMENTED:
                return None
            raise
        fee = getattr(response, "feeZat", None)
        estimator_version = getattr(response, "estimatorVersion", None)
        if (
            isinstance(fee, bool)
            or not isinstance(fee, int)
            or fee <= 0
            or isinstance(estimator_version, bool)
            or not isinstance(estimator_version, int)
            or estimator_version < 0
        ):
            raise LightwalletdDataError(
                "Lightwalletd returned an invalid ZIP-317 standard fee"
            )
        return {
            "marginal_fee_zat": fee,
            "estimator_version": estimator_version,
        }

    async def get_transaction_fee(self, transaction: Transaction) -> int:
        self._require_mainnet_wallet()
        standard_fee = await self.get_standard_fee()
        if standard_fee is None:
            raise FeeUnavailableError(
                "Lightwalletd does not implement GetStandardFee; no ZIP-317 "
                "fee can be selected safely"
            )
        self._validate_zec_v4_transaction(transaction, require_signable=True)
        if not transaction.inputs() or not transaction.outputs():
            raise ValueError("A fee requires at least one input and output")

        input_size = self._compact_size_length(len(transaction.inputs()))
        for txin in transaction.inputs():
            script = transaction.input_script(
                txin,
                estimate_size=True,
                coin=self.coin,
            )
            input_size += len(
                transaction.serialize_input(txin, script)
            ) // 2
        output_size = self._compact_size_length(len(transaction.outputs()))
        output_size += sum(
            len(transaction.serialize_output(output)) // 2
            for output in transaction.outputs()
        )
        logical_actions = max(
            2,
            math.ceil(input_size / 150),
            math.ceil(output_size / 34),
        )
        return standard_fee["marginal_fee_zat"] * logical_actions

    @staticmethod
    def _compact_size_length(value: int) -> int:
        if value < 253:
            return 1
        if value <= 0xFFFF:
            return 3
        if value <= 0xFFFFFFFF:
            return 5
        return 9

    async def estimate_fee(self, blocks: int = 1):
        self._require_mainnet_wallet()
        raise ClientCapabilityError(
            "Lightwalletd provides a ZIP-317 transaction fee, not a "
            "per-kilobyte estimate; use get_fee(transaction=...)"
        )

    async def get_fee(
        self,
        *,
        blocks: int | None = None,
        transaction: Transaction | None = None,
    ) -> dict[str, Any]:
        self._require_mainnet_wallet()
        if blocks is None and transaction is None:
            raise ValueError("Provide exactly one of blocks or transaction")
        if blocks is not None and transaction is not None:
            raise ValueError("Provide either blocks or transaction, not both")
        if blocks is not None:
            raise ClientCapabilityError(
                "Lightwalletd does not estimate a per-block fee rate; pass a "
                "complete v4 transaction"
            )
        if not isinstance(transaction, Transaction):
            raise ValueError("transaction must be a ZEC Transaction")
        value = await self.get_transaction_fee(transaction)
        return {
            "kind": "transaction_total",
            "value": value,
            "unit": "atomic_units",
            "blocks": None,
        }
