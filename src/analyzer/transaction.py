"""
Bitcoin transaction parsing and analysis.
"""
import struct
import math
from .primitives import hash256, reverse_hex, to_hex, read_varint
from .script import (
    classify_output_script, output_script_address,
    classify_input_script, disassemble_script,
    parse_op_return, witness_script_asm,
)


class ParseError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


# ---------------------------------------------------------------------------
# Raw transaction parsing
# ---------------------------------------------------------------------------

def parse_raw_tx(raw: bytes) -> dict:
    """
    Parse a raw Bitcoin transaction.
    Returns a dict with all fields needed for analysis.
    """
    offset = 0

    # Version (4 bytes LE)
    if len(raw) < 4:
        raise ParseError("INVALID_TX", "Transaction too short")
    version = struct.unpack_from("<I", raw, offset)[0]
    offset += 4

    # Detect SegWit marker/flag
    segwit = False
    if len(raw) > offset + 1 and raw[offset] == 0x00 and raw[offset + 1] == 0x01:
        segwit = True
        segwit_offset = offset  # position of marker byte
        offset += 2  # skip marker + flag

    # Inputs
    vin_count, offset = read_varint(raw, offset)
    vin = []
    for _ in range(vin_count):
        txid = raw[offset:offset+32]  # little-endian bytes
        offset += 32
        vout_index = struct.unpack_from("<I", raw, offset)[0]
        offset += 4
        script_len, offset = read_varint(raw, offset)
        script_sig = raw[offset:offset+script_len]
        offset += script_len
        sequence = struct.unpack_from("<I", raw, offset)[0]
        offset += 4
        vin.append({
            "txid_bytes": txid,             # raw bytes (LE)
            "txid": txid[::-1].hex(),       # display hex (reversed)
            "vout": vout_index,
            "script_sig": script_sig,
            "sequence": sequence,
            "witness": [],
        })

    # Outputs
    vout_count, offset = read_varint(raw, offset)
    vout = []
    for i in range(vout_count):
        value = struct.unpack_from("<q", raw, offset)[0]
        offset += 8
        script_len, offset = read_varint(raw, offset)
        script_pubkey = raw[offset:offset+script_len]
        offset += script_len
        vout.append({
            "n": i,
            "value_sats": value,
            "script_pubkey": script_pubkey,
        })

    # Witness data
    if segwit:
        for inp in vin:
            item_count, offset = read_varint(raw, offset)
            witness_items = []
            for _ in range(item_count):
                item_len, offset = read_varint(raw, offset)
                item = raw[offset:offset+item_len]
                offset += item_len
                witness_items.append(item)
            inp["witness"] = witness_items

    # Locktime (4 bytes LE)
    locktime = struct.unpack_from("<I", raw, offset)[0]
    offset += 4

    if offset != len(raw):
        raise ParseError("INVALID_TX", f"Unexpected bytes after transaction (parsed {offset}, total {len(raw)})")

    return {
        "version": version,
        "segwit": segwit,
        "segwit_marker_offset": segwit_offset if segwit else None,
        "vin": vin,
        "vout": vout,
        "locktime": locktime,
        "raw": raw,
    }


# ---------------------------------------------------------------------------
# txid / wtxid computation
# ---------------------------------------------------------------------------

def compute_txid(raw: bytes, segwit: bool, segwit_marker_offset: int | None) -> str:
    """Compute txid = hash256 of non-witness serialization."""
    if not segwit:
        return reverse_hex(hash256(raw))

    # Strip marker (0x00) and flag (0x01), and witness fields
    # Non-witness: version(4) + inputs + outputs + locktime(4)
    # We reconstruct by concatenating: raw[:segwit_marker_offset] (version) + inputs_outputs + locktime
    # The segwit marker is at offset 4 (after version).
    # So non-witness = raw[0:4] + raw[6:] but we need to skip witness data too.
    # Easier: re-serialize without witness.
    non_witness = _serialize_non_witness(raw)
    return reverse_hex(hash256(non_witness))


def compute_wtxid(raw: bytes) -> str:
    """Compute wtxid = hash256 of full serialization (including witness)."""
    return reverse_hex(hash256(raw))


def _serialize_non_witness(raw: bytes) -> bytes:
    """Re-serialize a segwit transaction without the witness marker/flag/data."""
    # Parse to reconstruct
    offset = 0
    version_bytes = raw[offset:offset+4]
    offset += 4
    # Skip marker + flag
    offset += 2

    # Read vin
    vin_start = offset
    vin_count, offset = read_varint(raw, offset)
    for _ in range(vin_count):
        offset += 32 + 4  # txid + vout
        script_len, offset = read_varint(raw, offset)
        offset += script_len + 4  # script + sequence

    # Read vout
    vout_start_orig = offset
    vout_count, offset = read_varint(raw, offset)
    for _ in range(vout_count):
        offset += 8  # value
        script_len, offset = read_varint(raw, offset)
        offset += script_len

    vout_end = offset

    # Skip witness data
    for _ in range(vin_count):
        item_count, offset = read_varint(raw, offset)
        for _ in range(item_count):
            item_len, offset = read_varint(raw, offset)
            offset += item_len

    locktime_bytes = raw[offset:offset+4]

    return version_bytes + raw[vin_start:vout_end] + locktime_bytes


# ---------------------------------------------------------------------------
# Weight / size computation
# ---------------------------------------------------------------------------

def compute_weight(raw: bytes, segwit: bool) -> tuple[int, int, int, int]:
    """
    Returns (size_bytes, weight, non_witness_bytes, witness_bytes).
    BIP141: weight = non_witness_bytes * 4 + witness_bytes * 1
    """
    size_bytes = len(raw)
    if not segwit:
        return size_bytes, size_bytes * 4, size_bytes, 0

    # Non-witness bytes = everything except the 2 segwit marker/flag bytes
    # and all witness data.
    # Witness bytes = 2 (marker+flag) + all witness item data (including length prefixes)
    non_witness = _serialize_non_witness(raw)
    non_witness_bytes = len(non_witness)
    witness_bytes = size_bytes - non_witness_bytes  # includes marker+flag
    weight = non_witness_bytes * 4 + witness_bytes
    return size_bytes, weight, non_witness_bytes, witness_bytes


def vbytes_from_weight(weight: int) -> int:
    return math.ceil(weight / 4)


# ---------------------------------------------------------------------------
# Locktime classification
# ---------------------------------------------------------------------------

def classify_locktime(locktime: int) -> str:
    if locktime == 0:
        return "none"
    elif locktime < 500_000_000:
        return "block_height"
    else:
        return "unix_timestamp"


# ---------------------------------------------------------------------------
# RBF detection
# ---------------------------------------------------------------------------

def detect_rbf(vin: list[dict]) -> bool:
    """BIP125: signals RBF if any input sequence < 0xFFFFFFFE."""
    return any(inp["sequence"] < 0xFFFFFFFE for inp in vin)


# ---------------------------------------------------------------------------
# BIP68 relative timelock
# ---------------------------------------------------------------------------

def parse_relative_timelock(sequence: int, version: int) -> dict:
    """Parse BIP68 relative timelock from sequence number."""
    # Disabled if version < 2 or bit 31 is set
    if version < 2 or (sequence & (1 << 31)):
        return {"enabled": False}

    # Bit 22 set = time-based (512s units), else block-based
    value = sequence & 0xFFFF
    if sequence & (1 << 22):
        return {"enabled": True, "type": "time", "value": value * 512}
    else:
        return {"enabled": True, "type": "blocks", "value": value}


# ---------------------------------------------------------------------------
# Prevout matching
# ---------------------------------------------------------------------------

def match_prevouts(vin: list[dict], prevouts: list[dict]) -> dict[tuple, dict]:
    """
    Build a lookup from (txid_hex, vout_index) -> prevout dict.
    Validates no missing/duplicate prevouts.
    """
    lookup = {}
    for p in prevouts:
        key = (p["txid"].lower(), p["vout"])
        if key in lookup:
            raise ParseError("INVALID_PREVOUTS", f"Duplicate prevout: {p['txid']}:{p['vout']}")
        lookup[key] = p

    # Verify every input has a matching prevout
    used = set()
    for inp in vin:
        key = (inp["txid"].lower(), inp["vout"])
        if key not in lookup:
            raise ParseError("MISSING_PREVOUT", f"Missing prevout for input {inp['txid']}:{inp['vout']}")
        if key in used:
            raise ParseError("INVALID_PREVOUTS", f"Input references same prevout twice: {inp['txid']}:{inp['vout']}")
        used.add(key)

    # Verify no extra prevouts
    for key in lookup:
        if key not in used:
            raise ParseError("INVALID_PREVOUTS", f"Extra prevout not referenced by any input: {key[0]}:{key[1]}")

    return lookup


# ---------------------------------------------------------------------------
# Full transaction analysis
# ---------------------------------------------------------------------------

def analyze_transaction(raw_hex: str, prevouts_list: list[dict], network: str = "mainnet") -> dict:
    """
    Full transaction analysis. Returns the JSON report dict.
    """
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError as e:
        raise ParseError("INVALID_TX", f"Invalid hex: {e}")

    tx = parse_raw_tx(raw)
    version = tx["version"]
    segwit = tx["segwit"]
    vin = tx["vin"]
    vout = tx["vout"]
    locktime = tx["locktime"]

    # Compute IDs
    txid = compute_txid(raw, segwit, tx.get("segwit_marker_offset"))
    wtxid = compute_wtxid(raw) if segwit else None

    # Size/weight
    size_bytes, weight, non_witness_bytes, witness_bytes = compute_weight(raw, segwit)
    vbytes = vbytes_from_weight(weight)

    # Match prevouts
    prevout_lookup = match_prevouts(vin, prevouts_list)

    # Compute fees
    total_input_sats = sum(
        prevout_lookup[(inp["txid"].lower(), inp["vout"])]["value_sats"]
        for inp in vin
    )
    total_output_sats = sum(o["value_sats"] for o in vout)
    fee_sats = total_input_sats - total_output_sats
    if fee_sats < 0:
        raise ParseError("INVALID_TX", f"Negative fee: inputs={total_input_sats}, outputs={total_output_sats}")
    fee_rate = round(fee_sats / vbytes, 2) if vbytes > 0 else 0.0

    # RBF
    rbf_signaling = detect_rbf(vin)

    # Locktime
    locktime_type = classify_locktime(locktime)

    # Build vin array
    vin_out = []
    for inp in vin:
        prevout_key = (inp["txid"].lower(), inp["vout"])
        prevout = prevout_lookup[prevout_key]
        prevout_script = bytes.fromhex(prevout["script_pubkey_hex"])

        witness_items = inp["witness"]
        script_sig = inp["script_sig"]

        spend_type = classify_input_script(script_sig, witness_items, prevout_script)
        address = output_script_address(prevout_script, network)
        script_asm = disassemble_script(script_sig)
        relative_tl = parse_relative_timelock(inp["sequence"], version)
        w_script_asm = witness_script_asm(witness_items, spend_type)

        vin_entry = {
            "txid": inp["txid"],
            "vout": inp["vout"],
            "sequence": inp["sequence"],
            "script_sig_hex": script_sig.hex(),
            "script_asm": script_asm,
            "witness": [item.hex() for item in witness_items],
            "script_type": spend_type,
            "address": address,
            "prevout": {
                "value_sats": prevout["value_sats"],
                "script_pubkey_hex": prevout["script_pubkey_hex"],
            },
            "relative_timelock": relative_tl,
        }
        if w_script_asm is not None:
            vin_entry["witness_script_asm"] = w_script_asm

        vin_out.append(vin_entry)

    # Build vout array
    vout_out = []
    for o in vout:
        script = o["script_pubkey"]
        stype = classify_output_script(script)
        address = output_script_address(script, network)
        script_asm = disassemble_script(script)

        vout_entry = {
            "n": o["n"],
            "value_sats": o["value_sats"],
            "script_pubkey_hex": script.hex(),
            "script_asm": script_asm,
            "script_type": stype,
            "address": address,
        }
        if stype == "op_return":
            vout_entry.update(parse_op_return(script))

        vout_out.append(vout_entry)

    # Warnings
    warnings = []
    if rbf_signaling:
        warnings.append({"code": "RBF_SIGNALING"})
    if fee_sats > 1_000_000 or fee_rate > 200:
        warnings.append({"code": "HIGH_FEE"})
    if any(o["value_sats"] < 546 and classify_output_script(bytes.fromhex(o["script_pubkey_hex"])) != "op_return"
           for o in vout_out):
        warnings.append({"code": "DUST_OUTPUT"})
    if any(o["script_type"] == "unknown" for o in vout_out):
        warnings.append({"code": "UNKNOWN_OUTPUT_SCRIPT"})

    # SegWit savings
    if segwit:
        weight_if_legacy = size_bytes * 4
        savings_pct = round((1 - weight / weight_if_legacy) * 100, 2)
        segwit_savings = {
            "witness_bytes": witness_bytes,
            "non_witness_bytes": non_witness_bytes,
            "total_bytes": size_bytes,
            "weight_actual": weight,
            "weight_if_legacy": weight_if_legacy,
            "savings_pct": savings_pct,
        }
    else:
        segwit_savings = None

    return {
        "ok": True,
        "network": network,
        "segwit": segwit,
        "txid": txid,
        "wtxid": wtxid,
        "version": version,
        "locktime": locktime,
        "size_bytes": size_bytes,
        "weight": weight,
        "vbytes": vbytes,
        "total_input_sats": total_input_sats,
        "total_output_sats": total_output_sats,
        "fee_sats": fee_sats,
        "fee_rate_sat_vb": fee_rate,
        "rbf_signaling": rbf_signaling,
        "locktime_type": locktime_type,
        "locktime_value": locktime,
        "segwit_savings": segwit_savings,
        "vin": vin_out,
        "vout": vout_out,
        "warnings": warnings,
    }
