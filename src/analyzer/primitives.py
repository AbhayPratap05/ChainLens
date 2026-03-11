"""
Bitcoin primitive utilities: hashing, encoding, varint, bech32, base58check.
"""
import hashlib
import struct


# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash256(data: bytes) -> bytes:
    """SHA256d — double SHA256."""
    return sha256(sha256(data))


def ripemd160(data: bytes) -> bytes:
    h = hashlib.new("ripemd160")
    h.update(data)
    return h.digest()


def hash160(data: bytes) -> bytes:
    """HASH160 = RIPEMD160(SHA256(data))."""
    return ripemd160(sha256(data))


# ---------------------------------------------------------------------------
# VarInt
# ---------------------------------------------------------------------------

def read_varint(data: bytes, offset: int) -> tuple[int, int]:
    """Return (value, new_offset)."""
    first = data[offset]
    if first < 0xFD:
        return first, offset + 1
    elif first == 0xFD:
        return struct.unpack_from("<H", data, offset + 1)[0], offset + 3
    elif first == 0xFE:
        return struct.unpack_from("<I", data, offset + 1)[0], offset + 5
    else:
        return struct.unpack_from("<Q", data, offset + 1)[0], offset + 9


def encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    elif n <= 0xFFFF:
        return b'\xfd' + struct.pack("<H", n)
    elif n <= 0xFFFFFFFF:
        return b'\xfe' + struct.pack("<I", n)
    else:
        return b'\xff' + struct.pack("<Q", n)


# ---------------------------------------------------------------------------
# Base58Check
# ---------------------------------------------------------------------------

BASE58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58_encode(data: bytes) -> str:
    count = 0
    for byte in data:
        if byte == 0:
            count += 1
        else:
            break
    n = int.from_bytes(data, "big")
    result = []
    while n > 0:
        n, remainder = divmod(n, 58)
        result.append(BASE58_ALPHABET[remainder:remainder+1])
    result.reverse()
    return (b"1" * count + b"".join(result)).decode("ascii")


def base58check_encode(version: int, payload: bytes) -> str:
    data = bytes([version]) + payload
    checksum = hash256(data)[:4]
    return base58_encode(data + checksum)


# ---------------------------------------------------------------------------
# Bech32 / Bech32m
# ---------------------------------------------------------------------------

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
BECH32M_CONST = 0x2bc830a3


def _bech32_polymod(values):
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= BECH32_GENERATOR[i] if ((b >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _bech32_create_checksum(hrp: str, data: list[int], spec: str) -> list[int]:
    const = BECH32M_CONST if spec == "bech32m" else 1
    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def _convertbits(data, frombits, tobits, pad=True) -> list[int]:
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = ((acc << frombits) | value) & 0xFFFFFF
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return []
    return ret


def bech32_encode(hrp: str, witver: int, witprog: bytes, spec: str = "bech32") -> str:
    data = [witver] + _convertbits(witprog, 8, 5)
    checksum = _bech32_create_checksum(hrp, data, spec)
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in data + checksum)


def p2wpkh_address(hash20: bytes, network: str = "mainnet") -> str:
    hrp = "bc" if network == "mainnet" else "tb"
    return bech32_encode(hrp, 0, hash20, "bech32")


def p2wsh_address(hash32: bytes, network: str = "mainnet") -> str:
    hrp = "bc" if network == "mainnet" else "tb"
    return bech32_encode(hrp, 0, hash32, "bech32")


def p2tr_address(xonly_pubkey: bytes, network: str = "mainnet") -> str:
    hrp = "bc" if network == "mainnet" else "tb"
    return bech32_encode(hrp, 1, xonly_pubkey, "bech32m")


def p2pkh_address(hash20: bytes, network: str = "mainnet") -> str:
    version = 0x00 if network == "mainnet" else 0x6F
    return base58check_encode(version, hash20)


def p2sh_address(hash20: bytes, network: str = "mainnet") -> str:
    version = 0x05 if network == "mainnet" else 0xC4
    return base58check_encode(version, hash20)


# ---------------------------------------------------------------------------
# Byte helpers
# ---------------------------------------------------------------------------

def to_hex(data: bytes) -> str:
    return data.hex()


def reverse_hex(data: bytes) -> str:
    """Return bytes reversed as hex string (for display of txid/block hash)."""
    return data[::-1].hex()
