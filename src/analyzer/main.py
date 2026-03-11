"""
CLI entry point for the Bitcoin transaction/block analyzer.
"""
import json
import os
import sys

def main():
    args = sys.argv[1:]

    if not args:
        print(json.dumps({"ok": False, "error": {"code": "INVALID_ARGS", "message": "Usage: main.py <fixture.json> or main.py --block <blk.dat> <rev.dat> <xor.dat>"}}))
        sys.exit(1)

    os.makedirs("out", exist_ok=True)
    OUT_DIR = os.environ.get("OUT_DIR", "out")
    os.makedirs(OUT_DIR, exist_ok=True)

    if args[0] == "--block":
        _run_block_mode(args[1:], out_dir=OUT_DIR)
    else:
        _run_tx_mode(args[0], out_dir=OUT_DIR)


def _run_tx_mode(fixture_path: str, out_dir: str = "out"):
    from .transaction import analyze_transaction, ParseError

    if not os.path.isfile(fixture_path):
        err = {"ok": False, "error": {"code": "FILE_NOT_FOUND", "message": f"Fixture not found: {fixture_path}"}}
        print(json.dumps(err))
        sys.exit(1)

    try:
        with open(fixture_path, "r") as f:
            fixture = json.load(f)
    except json.JSONDecodeError as e:
        err = {"ok": False, "error": {"code": "INVALID_FIXTURE", "message": f"Invalid JSON: {e}"}}
        print(json.dumps(err))
        sys.exit(1)

    raw_tx = fixture.get("raw_tx", "")
    prevouts = fixture.get("prevouts", [])
    network = fixture.get("network", "mainnet")

    if not raw_tx:
        err = {"ok": False, "error": {"code": "INVALID_FIXTURE", "message": "Missing raw_tx field"}}
        print(json.dumps(err))
        sys.exit(1)

    try:
        result = analyze_transaction(raw_tx, prevouts, network)
    except ParseError as e:
        err = {"ok": False, "error": {"code": e.code, "message": e.message}}
        print(json.dumps(err))
        sys.exit(1)
    except Exception as e:
        err = {"ok": False, "error": {"code": "INTERNAL_ERROR", "message": str(e)}}
        print(json.dumps(err))
        sys.exit(1)

    output = json.dumps(result, indent=2)
    txid = result["txid"]
    out_path = os.path.join(out_dir, f"{txid}.json")
    with open(out_path, "w") as f:
        f.write(output + "\n")

    print(output)


def _run_block_mode(args: list[str], out_dir: str = "out"):
    from .block import (xor_decode, parse_blk_file, parse_rev_file_with_checksums,
                        match_blocks_to_undo, analyze_block)
    from .transaction import ParseError

    if len(args) < 3:
        err = {"ok": False, "error": {"code": "INVALID_ARGS", "message": "Block mode requires: <blk.dat> <rev.dat> <xor.dat>"}}
        print(json.dumps(err))
        sys.exit(1)

    blk_path, rev_path, xor_path = args[0], args[1], args[2]

    for path in [blk_path, rev_path, xor_path]:
        if not os.path.isfile(path):
            err = {"ok": False, "error": {"code": "FILE_NOT_FOUND", "message": f"File not found: {path}"}}
            print(json.dumps(err))
            sys.exit(1)

    with open(blk_path, "rb") as f:
        raw_blk = f.read()
    with open(rev_path, "rb") as f:
        raw_rev = f.read()
    with open(xor_path, "rb") as f:
        xor_key = f.read()

    # XOR decode
    blk_data = xor_decode(raw_blk, xor_key)
    rev_data = xor_decode(raw_rev, xor_key)

    # Parse block and undo files
    try:
        blocks = parse_blk_file(blk_data)
        undo_entries = parse_rev_file_with_checksums(rev_data)
    except Exception as e:
        err = {"ok": False, "error": {"code": "INVALID_BLOCK_FILE", "message": str(e)}}
        print(json.dumps(err))
        sys.exit(1)

    if len(blocks) != len(undo_entries):
        err = {"ok": False, "error": {
            "code": "BLOCK_UNDO_MISMATCH",
            "message": f"Block file has {len(blocks)} blocks but undo file has {len(undo_entries)}"
        }}
        print(json.dumps(err))
        sys.exit(1)

    # Match blocks to undo data (handles out-of-order rev files)
    try:
        undo_blocks = match_blocks_to_undo(blocks, undo_entries)
    except Exception as e:
        err = {"ok": False, "error": {"code": "UNDO_MATCH_ERROR", "message": str(e)}}
        print(json.dumps(err))
        sys.exit(1)

    had_error = False
    for i, ((block_bytes, _), undo_bytes) in enumerate(zip(blocks, undo_blocks)):
        try:
            result = analyze_block(block_bytes, undo_bytes)
        except ParseError as e:
            result = {"ok": False, "error": {"code": e.code, "message": e.message}}
        except Exception as e:
            result = {"ok": False, "error": {"code": "INTERNAL_ERROR", "message": str(e)}}

        if result.get("ok"):
            block_hash = result["block_header"]["block_hash"]
        else:
            # Generate a fallback filename
            block_hash = f"error_block_{i:04d}"
            had_error = True

        out_path = os.path.join(out_dir, f"{block_hash}.json")
        with open(out_path, "w") as f:
            json.dump(result, f, separators=(',', ':'))
            f.write("\n")

    if had_error:
        sys.exit(1)


if __name__ == "__main__":
    main()
