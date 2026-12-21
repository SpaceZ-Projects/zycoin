# Ledger hardware support

Ledger support is an optional subsystem. Install its dependencies with:

```bash
python -m pip install "zycoin[hardware]"
```

The regular package does not require Ledger libraries. USB/HID discovery and
transport are implemented separately from the coin adapters; the Bitcoin
application client is loaded lazily by the Bitcoin-family adapter.

## Architecture

- `zycoin.hardware` owns capability metadata, device discovery, transport,
  shared device lifecycle, and typed errors.
- `zycoin.hardware.ledger.bitcoin` shares the host client and keystore logic
  for BTC and LTC, while keeping their transaction/app selection coin-specific.
  The adapters use Ledger's pinned `ledger-bitcoin==0.4.3` client.
- `zycoin.hardware.ledger.zcash` isolates the BTCZ and ZEC app extensions and
  signing rules. BTCZ and ZEC do not share branch IDs or signing parameters.

The adapters require the exact expected application identity. A matching
address format or BIP44 path does not establish application compatibility.
BTCZ and ZEC each require their respective Zcash-application APDU extension;
the Bitcoin application is not a substitute.

## Registered capability profiles

`get_coin_support()` reports the capability registered by ZyCoin. `SUPPORTED`
means the listed profile passed the documented host/emulator validation; it
does not certify a physical device, USB/HID access, a live network, or
broadcasting.

| Coin | Required application | Network / BIP44 | Supported signing profile | Minimum app |
|---|---|---|---|---|
| BTC | Bitcoin | Mainnet / `0` | Legacy non-witness single-signature P2PKH, transaction v1/v2, `SIGHASH_ALL` | 2.4.2 |
| LTC | Litecoin | Mainnet / `2` | Legacy non-witness single-signature P2PKH, transaction v1/v2, complete verified previous transactions, `SIGHASH_ALL` | 2.4.15 |
| BTCZ | Zcash app with BTCZ APDU extension | Mainnet / `177` | Transparent BitcoinZ v4 P2PKH, `SIGHASH_ALL` | No minimum registered |
| ZEC | Zcash app with ZEC APDU extension | Mainnet / `133` | Transparent Sapling v4 P2PKH, ZIP-243, `SIGHASH_ALL`, supported consensus branch IDs | No minimum registered |

BTC and LTC reject SegWit/witness, P2SH, Taproot, multisig, and other
unsupported profiles. LTC also excludes MWEB. BTCZ and ZEC do not support
shielded signing; ZEC v5/v6 transactions and unsupported branch IDs are
rejected. ZEC accepts only the explicitly implemented Sapling, Canopy, and
NU6.2 branch IDs. These restrictions apply to Ledger signing, not merely to
address encoding.

| Coin | Speculos targets represented by completed validation |
|---|---|
| BTC | Nano X, Nano S Plus, Stax, Flex, Apex P |
| LTC | Nano X, Nano S Plus, Stax, Flex, Apex P |
| BTCZ | See the BTCZ application and multi-target validation reports |
| ZEC | Five-target host/firmware flow validation |

No physical Ledger device has been used for these validations. In particular,
USB/HID discovery, physical-device behavior, app installation on hardware,
live-network transaction validation, and broadcast are not claimed. See the
[BTC capability report](../workspace/reports/btc-ledger-capability-enablement.md),
[BTC multi-target report](../workspace/reports/btc-ledger-multi-target-validation.md),
[LTC capability report](../workspace/reports/ltc-ledger-capability-enablement.md),
[LTC multi-target report](../workspace/reports/ltc-ledger-multi-target-validation.md),
[BTCZ validation report](../workspace/reports/ledger-multi-target-speculos.md),
and [ZEC capability report](../workspace/reports/zec-ledger-capability-enablement.md).

## Inspect capability and derive an address

```python
from zycoin.coin_loader import get_coin
from zycoin.hardware import connect_ledger_device, get_coin_support
from zycoin.hardware.ledger.bitcoin import BitcoinFamilyLedgerKeyStore

coin = get_coin("ltc")
capability = get_coin_support(coin)
if capability.status.value != "supported":
    raise RuntimeError(f"Ledger signing is not supported for {coin.ID}")

with connect_ledger_device() as device:
    keystore = BitcoinFamilyLedgerKeyStore.from_device(device, coin=coin)
    try:
        print(keystore.derive_address(for_change=0, n=0))
    finally:
        keystore.close()
```

Open the Litecoin application before connecting. For BTC use the Bitcoin
application. BTCZ and ZEC use their separate keystore classes from
`zycoin.hardware.ledger.zcash` and require the matching Zcash APDU extension.
Always close the keystore and device, including when app identification or
derivation fails. If more than one device is connected, pass an enumerated
`LedgerDeviceInfo` to `connect_ledger_device()` rather than selecting by an
assumed stable USB path.

For signing, supply a ZyCoin `Transaction`, explicit BIP44 input paths, and
the previous transactions required by that adapter. ZEC additionally requires
the explicit supported `branch_id`; choose it for the intended inclusion
height, not from BTCZ configuration or a static coin default. The BTC adapter
supports separately verified BTC change-output metadata; LTC does not expose
that feature. Outputs without valid change metadata remain ordinary outputs
for review. See the adapter APIs and transaction profile above before
constructing a signing request.

## Device discovery and transport boundaries

`discover_ledger_devices()` enumerates Ledger USB HID devices and returns
opaque IDs; discovery does not verify which app is open. Application identity
and adapter-specific extension checks happen only after transport connection.
Use the context manager returned by `connect_ledger_device()` so transport
resources close on success and failure.

The optional `ledgercomm[hid]` dependency provides HID access. ZyCoin also
uses LedgerCOMM TCP transport in Speculos tests. Emulator tests do not exercise
physical USB/HID framing, operating-system device permissions, or real-device
review behavior. A transport, app-identity, user-rejection, or signature
verification error is surfaced to the caller; ZyCoin does not retry signing
automatically.
