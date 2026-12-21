"""Hardware-wallet interfaces and coin capability descriptions."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Mapping

from ..coin_loader import CoinConfig, get_coin


class SupportStatus(str, Enum):
    SUPPORTED = "supported"
    UNSUPPORTED = "unsupported"
    UNAVAILABLE = "unavailable"


ZEC_SUPPORTED_BRANCH_IDS = (0x76B809BB, 0xE9FF75A6, 0x5437F330)


@dataclass(frozen=True)
class CoinSupport:
    coin_id: str
    status: SupportStatus
    application: str | None
    network: str
    bip44_coin_type: int
    address_types: tuple[str, ...]
    transaction_formats: tuple[str, ...]
    sighash_modes: tuple[str, ...]
    minimum_app_version: str | None
    notes: str
    consensus_branch_ids: tuple[int, ...] = ()


class APDUTransport(ABC):
    """Transport for one command/response exchange with an APDU device."""

    @abstractmethod
    def exchange(
        self,
        cla: int,
        ins: int,
        p1: int = 0,
        p2: int = 0,
        data: bytes = b"",
    ) -> tuple[int, bytes]:
        """Exchange one short APDU and return its status word and response."""

    @abstractmethod
    def close(self) -> None:
        """Close the underlying connection."""

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()


class HardwareKeyStore(ABC):
    """Minimal protocol shared by hardware-backed keystore adapters."""

    def __init__(self, coin: CoinConfig):
        self.coin = coin

    @abstractmethod
    def derive_pubkey(self, for_change: int, n: int) -> str:
        """Return a compressed public key for a receive/change index."""

    @abstractmethod
    def sign_transaction(self, tx, password=None, **kwargs):
        """Sign a transaction through the bound hardware adapter."""


_CAPABILITIES: Mapping[str, CoinSupport] = MappingProxyType({
    "btc": CoinSupport(
        coin_id="btc",
        status=SupportStatus.SUPPORTED,
        application="Bitcoin app",
        network="mainnet",
        bip44_coin_type=0,
        address_types=("P2PKH",),
        transaction_formats=("Bitcoin legacy non-witness v1/v2",),
        sighash_modes=("SIGHASH_ALL",),
        minimum_app_version="2.4.2",
        notes=(
            "Validated with the official Bitcoin app 2.4.2 and the pinned "
            "ledger-bitcoin 0.4.3 client on Nano X, Nano S Plus, Stax, Flex, "
            "and Apex P Speculos targets. Mainnet BIP44 coin type 0; legacy "
            "non-witness single-signature P2PKH inputs and outputs only; "
            "SIGHASH_ALL only. SegWit, nested SegWit, P2SH, Taproot, multisig, "
            "and other transaction profiles are rejected or unsupported. "
            "Physical-device, USB/HID, Bitcoin Core, and broadcast validation "
            "have not been performed."
        ),
    ),
    "btcz": CoinSupport(
        coin_id="btcz",
        status=SupportStatus.SUPPORTED,
        application="Zcash app with BTCZ APDU extension",
        network="mainnet",
        bip44_coin_type=177,
        address_types=("P2PKH",),
        transaction_formats=("BitcoinZ v4 transparent",),
        sighash_modes=("SIGHASH_ALL",),
        minimum_app_version=None,
        notes=(
            "The application is displayed as Zcash on Ledger. BTCZ support "
            "is identified by its dedicated APDU extension and is not a "
            "physical-device compatibility claim."
        ),
    ),
    "zec": CoinSupport(
        coin_id="zec",
        status=SupportStatus.SUPPORTED,
        application="Zcash app with ZEC APDU extension",
        network="mainnet",
        bip44_coin_type=133,
        address_types=("P2PKH",),
        transaction_formats=("Zcash Sapling v4 transparent",),
        sighash_modes=("SIGHASH_ALL",),
        minimum_app_version=None,
        notes=(
            "Supports transparent P2PKH only on mainnet: Sapling v4, "
            "SIGHASH_ALL, and the explicit Sapling, Canopy, and NU6.2 "
            "consensus branch IDs. Shielded and v5/v6 transactions are not supported. "
            "Host/firmware flows passed Speculos on five targets; physical-device "
            "validation is not available."
        ),
        consensus_branch_ids=ZEC_SUPPORTED_BRANCH_IDS,
    ),
    "flux": CoinSupport(
        coin_id="flux",
        status=SupportStatus.UNSUPPORTED,
        application=None,
        network="mainnet",
        bip44_coin_type=19167,
        address_types=(),
        transaction_formats=(),
        sighash_modes=(),
        minimum_app_version=None,
        notes="No compatible, verified Ledger adapter is implemented.",
    ),
    "zer": CoinSupport(
        coin_id="zer",
        status=SupportStatus.UNSUPPORTED,
        application=None,
        network="mainnet",
        bip44_coin_type=323,
        address_types=(),
        transaction_formats=(),
        sighash_modes=(),
        minimum_app_version=None,
        notes="No compatible, verified Ledger adapter is implemented.",
    ),
    "zerc": CoinSupport(
        coin_id="zerc",
        status=SupportStatus.UNSUPPORTED,
        application=None,
        network="mainnet",
        bip44_coin_type=1333,
        address_types=(),
        transaction_formats=(),
        sighash_modes=(),
        minimum_app_version=None,
        notes="No compatible, verified Ledger adapter is implemented.",
    ),
    "kmd": CoinSupport(
        coin_id="kmd",
        status=SupportStatus.UNSUPPORTED,
        application=None,
        network="mainnet",
        bip44_coin_type=141,
        address_types=(),
        transaction_formats=(),
        sighash_modes=(),
        minimum_app_version=None,
        notes="No compatible, verified Ledger adapter is implemented.",
    ),
    "ltc": CoinSupport(
        coin_id="ltc",
        status=SupportStatus.SUPPORTED,
        application="Litecoin app",
        network="mainnet",
        bip44_coin_type=2,
        address_types=("P2PKH",),
        transaction_formats=("Litecoin legacy non-witness v1/v2",),
        sighash_modes=("SIGHASH_ALL",),
        minimum_app_version="2.4.15",
        notes=(
            "Validated with the official Litecoin app 2.4.15 and pinned "
            "ledger-bitcoin 0.4.3 client on Nano X, Nano S Plus, Stax, Flex, "
            "and Apex P Speculos targets. Litecoin mainnet BIP44 coin type 2; "
            "legacy non-witness single-signature P2PKH inputs and outputs, "
            "transaction versions 1 and 2, complete verified previous "
            "transactions, and SIGHASH_ALL only. Requires Litecoin app "
            "version 2.4.15 or newer. SegWit, P2SH, Taproot, MWEB, multisig, "
            "and other transaction profiles are rejected or unsupported. "
            "Physical-device, USB/HID, network, and broadcast validation "
            "have not been performed."
        ),
    ),
})


def get_coin_support(coin: str | CoinConfig) -> CoinSupport:
    """Return the explicit Ledger capability state for a configured coin."""
    config = get_coin(coin) if isinstance(coin, str) else coin
    if not isinstance(config, CoinConfig):
        raise TypeError("coin must be a coin ID or CoinConfig")
    support = _CAPABILITIES.get(config.ID)
    if support is None:
        return CoinSupport(
            coin_id=config.ID,
            status=SupportStatus.UNSUPPORTED,
            application=None,
            network="mainnet",
            bip44_coin_type=config.BIP44_COIN_TYPE,
            address_types=(),
            transaction_formats=(),
            sighash_modes=(),
            minimum_app_version=None,
            notes="No compatible, verified Ledger adapter is implemented.",
        )
    if support.bip44_coin_type != config.BIP44_COIN_TYPE:
        raise ValueError(f"Ledger capability metadata mismatch for {config.ID}")
    return support
