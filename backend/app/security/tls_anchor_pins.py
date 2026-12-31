"""Selectable pins only. Each extra origin requires explicit local approval.

Each record pins DER and the canonical LF-terminated PEM of the same root.
Derived from the named certificates in the build host's /etc/ssl/certs.
No automatic root enrollment or trust-store fallback.
"""
from types import MappingProxyType

PINS = MappingProxyType({
    "ISRG Root X1": (
        "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6",
        "22b557a27055b33606b6559f37703928d3e4ad79f110b407d04986e1843543d1"),
    "ISRG Root X2": (
        "69729b8e15a86efc177a57afb7171dfc64add28c2fca8cf1507e34453ccb1470",
        "a13d881e11fe6df181b53841f9fa738a2d7ca9ae7be3d53c866f722b4242b013"),
    "DigiCert Global Root G2": (
        "cb3ccbb76031e5e0138f8dd39a23f9de47ffc35e43c1144cea27d46a5ab1cb5f",
        "5d550643b6400d4341550a9b14aedd0b4fac33ae5deb7d8247b6b4f799c13306"),
    "DigiCert Global Root G3": (
        "31ad6648f8104138c738f39ea4320133393e3a18cc02296ef97c2ac9ef6731d0",
        "1914cd2d4cde263315f9e32c7683fc0e1b921919ad12b256d49bf782011c03cc"),
    "GTS Root R1": (
        "d947432abde7b7fa90fc2e6b59101b1280e0e1c7e4e40fa3c6887fff57a7f4cf",
        "4195ea007a7ef8d3e2d338e8d9ff0083198e36bfa025442ddf41bb5213904fc2"),
    "GTS Root R4": (
        "349dfa4058c5e263123b398ae795573c4e1313c83fe68f93556cd5e8031b3c7d",
        "7e8b80d078d3dd77d3ed2108dd2b33412c12d7d72cb0965741c70708691776a2"),
    "Amazon Root CA 1": (
        "8ecde6884f3d87b1125ba31ac3fcb13d7016de7f57cc904fe1cb97c6ae98196e",
        "2c43952ee9e000ff2acc4e2ed0897c0a72ad5fa72c3d934e81741cbd54f05bd1"),
})
