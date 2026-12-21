from pathlib import Path
from setuptools import setup
README = Path(__file__).resolve().parent / "README.md"

setup(
    name="zycoin",
    version="1.1.4",
    description="Python client library for Bitcoin, BitcoinZ, Zcash, Komodo, Litecoin, and related blockchain networks using Electrum, Bitcore, and Lightwalletd APIs.",
    long_description=README.read_text(encoding="utf-8"),
    long_description_content_type="text/markdown",
    project_urls={
        "Homepage": "https://github.com/SpaceZ-Projects/zycoin",
        "Documentation": "https://github.com/SpaceZ-Projects/zycoin/tree/main/docs",
        "Source Code": "https://github.com/SpaceZ-Projects/zycoin",
        "Bug Tracker": "https://github.com/SpaceZ-Projects/zycoin/issues",
    },
    author="BitcoinZ Community",
    license="MIT",
    packages=[
        "zycoin",
        "zycoin.clients",
        "zycoin.clients.lightwalletd_proto",
        "zycoin.hardware",
        "zycoin.hardware.ledger",
        "zycoin.hardware.ledger.bitcoin",
        "zycoin.hardware.ledger.zcash",
    ],
    package_dir={
        "zycoin": "src",
        "zycoin.clients": "src/clients",
        "zycoin.clients.lightwalletd_proto": "src/clients/lightwalletd_proto",
        "zycoin.hardware": "src/hardware",
        "zycoin.hardware.ledger": "src/hardware/ledger",
        "zycoin.hardware.ledger.bitcoin": "src/hardware/ledger/bitcoin",
        "zycoin.hardware.ledger.zcash": "src/hardware/ledger/zcash",
    },
    package_data={
        'zycoin': [
            'wordlist/*.txt',
            'clients/*.py',
            'clients/lightwalletd_proto/*.proto',
            'coins/*.json',
        ]
    },
    python_requires=">=3.10",
    install_requires=[
        "ecdsa>=0.19.2",
        "pbkdf2>=1.3",
        "pyaes>=1.6.1",
        "aiohttp>=3.14.3; platform_system != 'Emscripten'",
        "websockets>=16.1.1; platform_system != 'Emscripten'",
        "grpcio>=1.76.0; platform_system != 'Emscripten'",
        "protobuf>=6.33.2; platform_system != 'Emscripten'",
    ],
    extras_require={
        "hardware": [
            "ledgercomm[hid]>=1.2.1",
            "ledger-bitcoin==0.4.3",
        ],
    },
    keywords=[
        "bitcoin",
        "btc",
        "bitcoinz",
        "btcz",
        "electrum",
        "blockchain",
        "zcash",
        "litecoin",
        "komodo",
        "zycoin",
        "bitcore"
    ],
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
    ],
)