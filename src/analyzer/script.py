"""
Bitcoin script parsing, disassembly, classification, and address derivation.
"""
import struct
from .primitives import (
    hash160, sha256,
    p2pkh_address, p2sh_address, p2wpkh_address, p2wsh_address, p2tr_address,
    to_hex,
)

# ---------------------------------------------------------------------------
# Opcode table
# ---------------------------------------------------------------------------

OP_NAMES = {
    0x00: "OP_0",
    0x4c: "OP_PUSHDATA1",
    0x4d: "OP_PUSHDATA2",
    0x4e: "OP_PUSHDATA4",
    0x4f: "OP_1NEGATE",
    0x50: "OP_RESERVED",
    0x51: "OP_1",
    0x52: "OP_2",
    0x53: "OP_3",
    0x54: "OP_4",
    0x55: "OP_5",
    0x56: "OP_6",
    0x57: "OP_7",
    0x58: "OP_8",
    0x59: "OP_9",
    0x5a: "OP_10",
    0x5b: "OP_11",
    0x5c: "OP_12",
    0x5d: "OP_13",
    0x5e: "OP_14",
    0x5f: "OP_15",
    0x60: "OP_16",
    0x61: "OP_NOP",
    0x62: "OP_VER",
    0x63: "OP_IF",
    0x64: "OP_NOTIF",
    0x65: "OP_VERIF",
    0x66: "OP_VERNOTIF",
    0x67: "OP_ELSE",
    0x68: "OP_ENDIF",
    0x69: "OP_VERIFY",
    0x6a: "OP_RETURN",
    0x6b: "OP_TOALTSTACK",
    0x6c: "OP_FROMALTSTACK",
    0x6d: "OP_2DROP",
    0x6e: "OP_2DUP",
    0x6f: "OP_3DUP",
    0x70: "OP_2OVER",
    0x71: "OP_2ROT",
    0x72: "OP_2SWAP",
    0x73: "OP_IFDUP",
    0x74: "OP_DEPTH",
    0x75: "OP_DROP",
    0x76: "OP_DUP",
    0x77: "OP_NIP",
    0x78: "OP_OVER",
    0x79: "OP_PICK",
    0x7a: "OP_ROLL",
    0x7b: "OP_ROT",
    0x7c: "OP_SWAP",
    0x7d: "OP_TUCK",
    0x7e: "OP_CAT",
    0x7f: "OP_SUBSTR",
    0x80: "OP_LEFT",
    0x81: "OP_RIGHT",
    0x82: "OP_SIZE",
    0x83: "OP_INVERT",
    0x84: "OP_AND",
    0x85: "OP_OR",
    0x86: "OP_XOR",
    0x87: "OP_EQUAL",
    0x88: "OP_EQUALVERIFY",
    0x89: "OP_RESERVED1",
    0x8a: "OP_RESERVED2",
    0x8b: "OP_1ADD",
    0x8c: "OP_1SUB",
    0x8d: "OP_2MUL",
    0x8e: "OP_2DIV",
    0x8f: "OP_NEGATE",
    0x90: "OP_ABS",
    0x91: "OP_NOT",
    0x92: "OP_0NOTEQUAL",
    0x93: "OP_ADD",
    0x94: "OP_SUB",
    0x95: "OP_MUL",
    0x96: "OP_DIV",
    0x97: "OP_MOD",
    0x98: "OP_LSHIFT",
    0x99: "OP_RSHIFT",
    0x9a: "OP_BOOLAND",
    0x9b: "OP_BOOLOR",
    0x9c: "OP_NUMEQUAL",
    0x9d: "OP_NUMEQUALVERIFY",
    0x9e: "OP_NUMNOTEQUAL",
    0x9f: "OP_LESSTHAN",
    0xa0: "OP_GREATERTHAN",
    0xa1: "OP_LESSTHANOREQUAL",
    0xa2: "OP_GREATERTHANOREQUAL",
    0xa3: "OP_MIN",
    0xa4: "OP_MAX",
    0xa5: "OP_WITHIN",
    0xa6: "OP_RIPEMD160",
    0xa7: "OP_SHA1",
    0xa8: "OP_SHA256",
    0xa9: "OP_HASH160",
    0xaa: "OP_HASH256",
    0xab: "OP_CODESEPARATOR",
    0xac: "OP_CHECKSIG",
    0xad: "OP_CHECKSIGVERIFY",
    0xae: "OP_CHECKMULTISIG",
    0xaf: "OP_CHECKMULTISIGVERIFY",
    0xb0: "OP_NOP1",
    0xb1: "OP_CHECKLOCKTIMEVERIFY",
    0xb2: "OP_CHECKSEQUENCEVERIFY",
    0xb3: "OP_NOP4",
    0xb4: "OP_NOP5",
    0xb5: "OP_NOP6",
    0xb6: "OP_NOP7",
    0xb7: "OP_NOP8",
    0xb8: "OP_NOP9",
    0xb9: "OP_NOP10",
    0xba: "OP_CHECKSIGADD",
}


def disassemble_script(script: bytes) -> str:
    """Return space-separated ASM string for a script."""
    if not script:
        return ""
    tokens = []
    i = 0
    while i < len(script):
        op = script[i]
        i += 1

        if op == 0x00:
            tokens.append("OP_0")
        elif 0x01 <= op <= 0x4b:
            # Direct push: OP_PUSHBYTES_<n>
            n = op
            data = script[i:i+n]
            i += n
            tokens.append(f"OP_PUSHBYTES_{n}")
            tokens.append(data.hex())
        elif op == 0x4c:  # OP_PUSHDATA1
            n = script[i]
            i += 1
            data = script[i:i+n]
            i += n
            tokens.append("OP_PUSHDATA1")
            tokens.append(data.hex())
        elif op == 0x4d:  # OP_PUSHDATA2
            n = struct.unpack_from("<H", script, i)[0]
            i += 2
            data = script[i:i+n]
            i += n
            tokens.append("OP_PUSHDATA2")
            tokens.append(data.hex())
        elif op == 0x4e:  # OP_PUSHDATA4
            n = struct.unpack_from("<I", script, i)[0]
            i += 4
            data = script[i:i+n]
            i += n
            tokens.append("OP_PUSHDATA4")
            tokens.append(data.hex())
        elif op in OP_NAMES:
            tokens.append(OP_NAMES[op])
        else:
            tokens.append(f"OP_UNKNOWN_{op:#04x}")

    return " ".join(tokens)


# ---------------------------------------------------------------------------
# Output script classification
# ---------------------------------------------------------------------------

def classify_output_script(script: bytes) -> str:
    """Classify scriptPubKey into one of the standard types."""
    n = len(script)

    # P2PKH: OP_DUP OP_HASH160 OP_PUSHBYTES_20 <20b> OP_EQUALVERIFY OP_CHECKSIG
    if n == 25 and script[0] == 0x76 and script[1] == 0xa9 and script[2] == 0x14 and script[23] == 0x88 and script[24] == 0xac:
        return "p2pkh"

    # P2SH: OP_HASH160 OP_PUSHBYTES_20 <20b> OP_EQUAL
    if n == 23 and script[0] == 0xa9 and script[1] == 0x14 and script[22] == 0x87:
        return "p2sh"

    # P2WPKH: OP_0 OP_PUSHBYTES_20 <20b>
    if n == 22 and script[0] == 0x00 and script[1] == 0x14:
        return "p2wpkh"

    # P2WSH: OP_0 OP_PUSHBYTES_32 <32b>
    if n == 34 and script[0] == 0x00 and script[1] == 0x20:
        return "p2wsh"

    # P2TR: OP_1 OP_PUSHBYTES_32 <32b>
    if n == 34 and script[0] == 0x51 and script[1] == 0x20:
        return "p2tr"

    # OP_RETURN
    if n >= 1 and script[0] == 0x6a:
        return "op_return"

    return "unknown"


def output_script_address(script: bytes, network: str = "mainnet") -> str | None:
    """Derive address from output script. Returns None for unknown/op_return."""
    stype = classify_output_script(script)
    if stype == "p2pkh":
        return p2pkh_address(script[3:23], network)
    elif stype == "p2sh":
        return p2sh_address(script[2:22], network)
    elif stype == "p2wpkh":
        return p2wpkh_address(script[2:22], network)
    elif stype == "p2wsh":
        return p2wsh_address(script[2:34], network)
    elif stype == "p2tr":
        return p2tr_address(script[2:34], network)
    return None


# ---------------------------------------------------------------------------
# OP_RETURN payload parsing
# ---------------------------------------------------------------------------

def parse_op_return(script: bytes) -> dict:
    """Parse OP_RETURN payload, return dict with data_hex, data_utf8, protocol."""
    # Skip the OP_RETURN opcode (0x6a)
    i = 1
    chunks = []
    while i < len(script):
        op = script[i]
        i += 1
        if 0x01 <= op <= 0x4b:
            n = op
            chunks.append(script[i:i+n])
            i += n
        elif op == 0x4c:
            n = script[i]
            i += 1
            chunks.append(script[i:i+n])
            i += n
        elif op == 0x4d:
            n = struct.unpack_from("<H", script, i)[0]
            i += 2
            chunks.append(script[i:i+n])
            i += n
        elif op == 0x4e:
            n = struct.unpack_from("<I", script, i)[0]
            i += 4
            chunks.append(script[i:i+n])
            i += n
        # else: non-push opcode, ignore

    data = b"".join(chunks)
    data_hex = data.hex()

    try:
        data_utf8 = data.decode("utf-8")
    except UnicodeDecodeError:
        data_utf8 = None

    # Protocol detection
    if data_hex.startswith("6f6d6e69"):
        protocol = "omni"
    elif data_hex.startswith("0109f91102"):
        protocol = "opentimestamps"
    else:
        protocol = "unknown"

    return {
        "op_return_data_hex": data_hex,
        "op_return_data_utf8": data_utf8,
        "op_return_protocol": protocol,
    }


# ---------------------------------------------------------------------------
# Input script classification
# ---------------------------------------------------------------------------

def classify_input_script(script_sig: bytes, witness: list[bytes], prevout_script: bytes) -> str:
    """
    Classify the spend type for a transaction input.
    Uses scriptSig + witness + prevout scriptPubKey.
    """
    prevout_type = classify_output_script(prevout_script)

    if prevout_type == "p2wpkh":
        return "p2wpkh"

    if prevout_type == "p2wsh":
        return "p2wsh"

    if prevout_type == "p2tr":
        # Taproot keypath: exactly 1 witness item (64 or 65 bytes schnorr sig)
        # Taproot scriptpath: 2+ witness items, last-1 item is script, last item control block
        if len(witness) >= 2:
            # Check control block: last witness item starts with 0xc0 or 0xc1 (tapleaf version 0xc0 with/without parity)
            cb = witness[-1]
            if len(cb) >= 1 and (cb[0] & 0xfe) == 0xc0:
                return "p2tr_scriptpath"
        return "p2tr_keypath"

    if prevout_type == "p2pkh":
        return "p2pkh"

    if prevout_type == "p2sh":
        # Check for nested segwit: scriptSig pushes a redeem script
        if len(witness) > 0 and len(script_sig) > 0:
            # Extract redeem script (last push of scriptSig)
            redeem = _last_push(script_sig)
            if redeem is not None:
                redeem_type = classify_output_script(redeem)
                if redeem_type == "p2wpkh":
                    return "p2sh-p2wpkh"
                if redeem_type == "p2wsh":
                    return "p2sh-p2wsh"
        return "unknown"  # plain P2SH (non-nested) not in valid input type enum

    return "unknown"


def _last_push(script: bytes) -> bytes | None:
    """Extract the data pushed by the last push opcode in a script."""
    last = None
    i = 0
    while i < len(script):
        op = script[i]
        i += 1
        if 0x01 <= op <= 0x4b:
            n = op
            last = script[i:i+n]
            i += n
        elif op == 0x4c:
            n = script[i]; i += 1
            last = script[i:i+n]; i += n
        elif op == 0x4d:
            n = struct.unpack_from("<H", script, i)[0]; i += 2
            last = script[i:i+n]; i += n
        elif op == 0x4e:
            n = struct.unpack_from("<I", script, i)[0]; i += 4
            last = script[i:i+n]; i += n
        else:
            pass
    return last


def witness_script_asm(witness: list[bytes], spend_type: str) -> str | None:
    """
    For p2wsh and p2sh-p2wsh inputs, return ASM disassembly of the witnessScript
    (last witness item).
    """
    if spend_type in ("p2wsh", "p2sh-p2wsh") and len(witness) >= 1:
        return disassemble_script(witness[-1])
    return None
