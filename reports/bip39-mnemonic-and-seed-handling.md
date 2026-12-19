# BIP-39 mnemonic and seed handling

ZyCoin preserves 24-word BIP-39 recovery phrases as the default input to
transparent BIP-44 wallet derivation. Generation, validation, and seed
derivation support the bundled English, Spanish, French, Turkish, Russian,
Czech, Japanese, Portuguese, and Simplified Chinese wordlists. The optional
BIP-39 passphrase is included in seed derivation and changes the resulting
keys and addresses. It is distinct from the password used to encrypt an
explicitly exported wallet record.

Electrum's versioned 12-word seed format is available when explicitly selected
with `mnemonic_format="electrum"`. It uses Electrum's seed-version prefix,
normalization, and PBKDF2 salt; it does not change the default BIP-39 seed path.
Legacy Electrum v1 seeds are not supported. Wallet construction and transparent
transaction signing accept the selected mnemonic format and wordlist language.

The mnemonic tests exercise BIP-39 preservation, every bundled wordlist,
Electrum seed generation and derivation, wallet construction, and transaction
signing. See the [user guide](../docs/USER_GUIDE.md#transparent-wallet).

Recovery phrases, passphrases, seeds, and derived keys are secret wallet
material. Documentation uses generated examples only. Python does not
guarantee secret zeroization; do not print, log, commit, or send production
recovery material.
