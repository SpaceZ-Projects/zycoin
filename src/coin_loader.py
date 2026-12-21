import json
import re
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Mapping
from urllib.parse import urlsplit


_REQUIRED_FIELDS = frozenset({
    "ID",
    "NAME",
    "SYMBOL",
    "BIP44_COIN_TYPE",
    "WIF_PREFIX",
    "ADDRTYPE_P2PKH",
    "ADDRTYPE_P2SH",
    "DEFAULT_PORTS",
    "SERVERS",
    "EXPLORER",
    "BITCORE_API",
    "BITCORE_SOCKET_PATH",
    "XPUB_HEADERS",
    "XPRV_HEADERS",
    "BRANCH_ID",
    "TX_VERSION",
    "OVERWINTERED",
    "VERSION_GROUP_ID",
})
_OPTIONAL_FIELDS = frozenset({
    "LIGHTWALLETD_SERVERS",
    "LIGHTWALLETD_TESTNET_SERVERS",
})
_COIN_ID = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_HEX = re.compile(r"^(?:[0-9a-fA-F]{2})+$")
_PORTS = frozenset({"t", "s", "w"})


@dataclass(frozen=True)
class LightwalletdServer:
    host: str
    port: int
    tls: bool


@dataclass(frozen=True)
class CoinConfig:
    ID: str
    NAME: str
    SYMBOL: str
    BIP44_COIN_TYPE: int
    WIF_PREFIX: int
    ADDRTYPE_P2PKH: bytes
    ADDRTYPE_P2SH: bytes
    DEFAULT_PORTS: Mapping[str, str]
    SERVERS: tuple[str, ...]
    EXPLORER: str
    BITCORE_API: str
    BITCORE_SOCKET_PATH: str
    XPUB_HEADERS: Mapping[str, int]
    XPRV_HEADERS: Mapping[str, int]
    BRANCH_ID: int
    TX_VERSION: int
    OVERWINTERED: bool
    VERSION_GROUP_ID: int | None
    LIGHTWALLETD_SERVERS: tuple[LightwalletdServer, ...] = ()
    LIGHTWALLETD_TESTNET_SERVERS: tuple[LightwalletdServer, ...] = ()


def _fail(path: Path, message: str) -> ValueError:
    return ValueError(f"{path.name}: {message}")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _require_text(data, field, path, *, nonempty=True):
    value = data[field]
    if not isinstance(value, str) or (nonempty and not value.strip()):
        raise _fail(path, f"{field} must be a non-empty string")
    return value


def _require_uint(data, field, maximum, path):
    value = data[field]
    if isinstance(value, bool) or not isinstance(value, int):
        raise _fail(path, f"{field} must be an integer")
    if not 0 <= value <= maximum:
        raise _fail(path, f"{field} must be between 0 and {maximum}")
    return value


def _parse_hex_prefix(data, field, path):
    value = _require_text(data, field, path)
    if not _HEX.fullmatch(value):
        raise _fail(path, f"{field} must be an even-length hexadecimal string")
    prefix = bytes.fromhex(value)
    if len(prefix) not in (1, 2):
        raise _fail(path, f"{field} must contain one or two bytes")
    return prefix


def _parse_ports(data, path):
    value = data["DEFAULT_PORTS"]
    if (
        not isinstance(value, dict)
        or not value
        or not set(value).issubset(_PORTS)
    ):
        raise _fail(path, "DEFAULT_PORTS must contain supported t, s, and/or w keys")
    ports = {}
    for key, port in value.items():
        if not isinstance(port, str) or not port.isdecimal():
            raise _fail(path, f"DEFAULT_PORTS.{key} must be a decimal string")
        if not 1 <= int(port) <= 65535:
            raise _fail(path, f"DEFAULT_PORTS.{key} must be between 1 and 65535")
        ports[key] = port
    return MappingProxyType(ports)


def _parse_servers(data, path):
    value = data["SERVERS"]
    if not isinstance(value, list) or any(
        not isinstance(host, str) or not host.strip() for host in value
    ):
        raise _fail(path, "SERVERS must be an array of non-empty strings")
    if len(set(value)) != len(value):
        raise _fail(path, "SERVERS must not contain duplicates")
    return tuple(value)


def _parse_lightwalletd_servers(data, field_name, path):
    value = data.get(field_name, [])
    if not isinstance(value, list):
        raise _fail(path, f"{field_name} must be an array")

    servers = []
    seen = set()
    for index, server in enumerate(value):
        field = f"{field_name}[{index}]"
        if not isinstance(server, dict) or set(server) != {"host", "port", "tls"}:
            raise _fail(path, f"{field} must contain exactly host, port, and tls")
        host = server["host"]
        if (
            not isinstance(host, str)
            or not host.strip()
            or any(character.isspace() for character in host)
            or "/" in host
            or "://" in host
        ):
            raise _fail(path, f"{field}.host must be a hostname")
        port = server["port"]
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise _fail(path, f"{field}.port must be an integer from 1 to 65535")
        tls = server["tls"]
        if not isinstance(tls, bool):
            raise _fail(path, f"{field}.tls must be a boolean")
        normalized = (host.casefold(), port)
        if normalized in seen:
            raise _fail(path, f"{field} duplicates a Lightwalletd host and port")
        seen.add(normalized)
        servers.append(LightwalletdServer(host=host, port=port, tls=tls))
    return tuple(servers)


def _parse_headers(data, field, path):
    value = data[field]
    if not isinstance(value, dict) or not value:
        raise _fail(path, f"{field} must be a non-empty object")
    headers = {}
    for name, header in value.items():
        if not isinstance(name, str) or not name.strip():
            raise _fail(path, f"{field} keys must be non-empty strings")
        if isinstance(header, bool) or not isinstance(header, int):
            raise _fail(path, f"{field}.{name} must be an integer")
        if not 0 <= header <= 0xFFFFFFFF:
            raise _fail(path, f"{field}.{name} must be a 32-bit unsigned integer")
        headers[name] = header
    if len(set(headers.values())) != len(headers):
        raise _fail(path, f"{field} header values must be unique")
    return MappingProxyType(headers)


def _parse_url(data, field, path, *, allow_empty=False):
    value = _require_text(data, field, path, nonempty=not allow_empty)
    if allow_empty and not value.strip():
        return ""
    try:
        parsed = urlsplit(value)
        parsed.port
    except ValueError as exc:
        raise _fail(path, f"{field} is malformed: {exc}") from exc
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or any(character.isspace() for character in parsed.netloc)
    ):
        raise _fail(path, f"{field} must be an absolute HTTP(S) URL")
    return value


def _parse_coin(data, path):
    if not isinstance(data, dict):
        raise _fail(path, "configuration must be a JSON object")
    actual_fields = set(data)
    missing = _REQUIRED_FIELDS - actual_fields
    unknown = actual_fields - _REQUIRED_FIELDS - _OPTIONAL_FIELDS
    if missing:
        raise _fail(path, f"missing required fields: {', '.join(sorted(missing))}")
    if unknown:
        raise _fail(path, f"unknown fields: {', '.join(sorted(unknown))}")

    coin_id = _require_text(data, "ID", path).lower()
    if not _COIN_ID.fullmatch(coin_id):
        raise _fail(path, "ID must contain only lowercase letters, digits, '_' or '-'")

    symbol = _require_text(data, "SYMBOL", path)
    name = _require_text(data, "NAME", path)
    socket_path = _require_text(data, "BITCORE_SOCKET_PATH", path)
    if not socket_path.startswith("/") or not socket_path.endswith("/"):
        raise _fail(path, "BITCORE_SOCKET_PATH must begin and end with '/'")
    overwintered = data["OVERWINTERED"]
    if not isinstance(overwintered, bool):
        raise _fail(path, "OVERWINTERED must be a boolean")
    version_group_id = data["VERSION_GROUP_ID"]
    if overwintered:
        if isinstance(version_group_id, bool) or not isinstance(version_group_id, int):
            raise _fail(path, "VERSION_GROUP_ID must be an integer for Overwinter transactions")
        if not 0 <= version_group_id <= 0xFFFFFFFF:
            raise _fail(path, "VERSION_GROUP_ID must be a 32-bit unsigned integer")
    elif version_group_id is not None:
        raise _fail(path, "VERSION_GROUP_ID must be null for legacy transactions")
    tx_version = _require_uint(data, "TX_VERSION", 0x7FFFFFFF, path)
    if tx_version == 0:
        raise _fail(path, "TX_VERSION must be positive")

    return CoinConfig(
        ID=coin_id,
        NAME=name,
        SYMBOL=symbol,
        BIP44_COIN_TYPE=_require_uint(
            data, "BIP44_COIN_TYPE", 0x7FFFFFFF, path
        ),
        WIF_PREFIX=_require_uint(data, "WIF_PREFIX", 0xFF, path),
        ADDRTYPE_P2PKH=_parse_hex_prefix(data, "ADDRTYPE_P2PKH", path),
        ADDRTYPE_P2SH=_parse_hex_prefix(data, "ADDRTYPE_P2SH", path),
        DEFAULT_PORTS=_parse_ports(data, path),
        SERVERS=_parse_servers(data, path),
        EXPLORER=_parse_url(data, "EXPLORER", path),
        BITCORE_API=_parse_url(data, "BITCORE_API", path, allow_empty=True),
        BITCORE_SOCKET_PATH=socket_path,
        XPUB_HEADERS=_parse_headers(data, "XPUB_HEADERS", path),
        XPRV_HEADERS=_parse_headers(data, "XPRV_HEADERS", path),
        BRANCH_ID=_require_uint(data, "BRANCH_ID", 0xFFFFFFFF, path),
        TX_VERSION=tx_version,
        OVERWINTERED=overwintered,
        VERSION_GROUP_ID=version_group_id,
        LIGHTWALLETD_SERVERS=_parse_lightwalletd_servers(
            data,
            "LIGHTWALLETD_SERVERS",
            path,
        ),
        LIGHTWALLETD_TESTNET_SERVERS=_parse_lightwalletd_servers(
            data,
            "LIGHTWALLETD_TESTNET_SERVERS",
            path,
        ),
    )


def load_coins(directory: str | Path | None = None) -> Mapping[str, CoinConfig]:
    """Load and validate coin definitions from a directory of JSON files."""
    coin_dir = (
        Path(directory).resolve()
        if directory is not None
        else Path(__file__).resolve().parent / "coins"
    )
    if not coin_dir.is_dir():
        raise FileNotFoundError(f"Coin configuration directory not found: {coin_dir}")

    files = sorted(coin_dir.glob("*.json"))
    if not files:
        raise ValueError(f"No coin JSON files found in {coin_dir}")

    registry = {}
    symbols = {}
    for path in files:
        try:
            with path.open(encoding="utf-8") as config_file:
                data = json.load(config_file, object_pairs_hook=_unique_object)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
            raise _fail(path, f"invalid JSON configuration: {exc}") from exc

        config = _parse_coin(data, path)
        if config.ID in registry:
            raise _fail(path, f"duplicate coin ID: {config.ID}")
        normalized_symbol = config.SYMBOL.casefold()
        if normalized_symbol in symbols:
            raise _fail(
                path,
                f"duplicate coin symbol {config.SYMBOL!r} "
                f"(already used by {symbols[normalized_symbol]})",
            )
        registry[config.ID] = config
        symbols[normalized_symbol] = config.ID

    return MappingProxyType(registry)


COINS = load_coins()
DEFAULT_COIN = COINS["btcz"]


def get_coin(coin_id: str) -> CoinConfig:
    if not isinstance(coin_id, str):
        raise TypeError("Coin ID must be a string")
    key = coin_id.strip().lower()
    try:
        return COINS[key]
    except KeyError as exc:
        raise ValueError(f"Unknown coin: {coin_id}") from exc
