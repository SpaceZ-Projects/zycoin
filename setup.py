from pathlib import Path
from setuptools import setup
README = Path(__file__).resolve().parent / "README.md"

setup(
    name="zycoin",
    version="1.1.3",
    description="Python client library for BitcoinZ, Komodo, Litecoin, and related blockchain networks using Electrum and Bitcore APIs.",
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
    packages=["zycoin"],
    package_dir={"zycoin": "src"},
    package_data={
        'zycoin': [
            'wordlist/*.txt',
            'clients/*.py',
            'coins/*.json',
        ]
    },
    python_requires=">=3.10",
    install_requires=[
        "ecdsa>=0.19.2",
        "pbkdf2>=1.3",
        "pyaes>=1.6.1",
        "aiohttp>=3.14.3; platform_system != 'Emscripten'",
        "websockets>=16.1.1; platform_system != 'Emscripten'"
    ],
    keywords=[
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