# Chain Lens

A Bitcoin transaction and block analyzer with a CLI for machine-checkable JSON reports and a web visualizer for human-friendly exploration.

Built as part of the [Summer of Bitcoin](https://www.summerofbitcoin.org/) 2026 Developer Challenge.

## Features

### CLI Analyzer

- Parses raw Bitcoin transactions from hex-encoded data
- Full SegWit support (P2WPKH, P2WSH, P2TR) with proper txid/wtxid computation
- Weight and virtual bytes calculation per BIP141
- Fee and fee-rate computation from prevout matching
- Script classification: P2PKH, P2SH, P2WPKH, P2WSH, P2TR, OP_RETURN, nested SegWit variants
- Address derivation: Base58Check, Bech32, Bech32m
- BIP125 RBF signal detection and BIP68 relative timelock parsing
- OP_RETURN payload parsing with protocol detection (Omni, OpenTimestamps)
- Block parsing mode: reads Bitcoin Core blk/rev .dat files with XOR decoding, merkle root validation, and per-block reporting

### Web Visualizer

- Interactive dark-themed UI built with React
- Value-flow diagrams showing inputs, fee, and outputs
- SegWit savings visualization
- Script-type badges with explanatory tooltips
- Collapsible input/output details with witness data and ASM
- Block explorer with transaction drill-down

## Tech Stack

| Component     | Technology                                          |
| ------------- | --------------------------------------------------- |
| Core Analyzer | Python 3 (pure stdlib, no third-party dependencies) |
| Web Frontend  | React 18, Vite 5                                    |
| Web Backend   | Node.js, Express                                    |

## Getting Started

### Prerequisites

- Python 3.8+
- Node.js 18+

### Setup

```bash
./setup.sh
```

This installs Node.js dependencies and builds the frontend.

### CLI Usage

**Analyze a single transaction:**

```bash
./cli.sh fixtures/transactions/tx_legacy_p2pkh.json
```

Output is written to `out/<txid>.json` and printed to stdout.

**Analyze blocks from Bitcoin Core data files:**

```bash
./cli.sh --block <blk.dat> <rev.dat> <xor.dat>
```

Output is written to `out/<block_hash>.json` for each block.

### Web Visualizer

```bash
./web.sh
```

Opens at `http://127.0.0.1:3000` (or the port set via `PORT` env var). Paste transaction JSON or upload block files to visualize.

## Project Structure

```
src/
  analyzer/            # Python CLI engine
    main.py            # Entrypoint: arg parsing, mode dispatch
    transaction.py     # Transaction parsing, analysis, JSON report
    block.py           # Block parsing, XOR decode, undo data, merkle
    script.py          # Script disassembly, classification, addresses
    primitives.py      # Hash functions, Base58, Bech32/m, varint
  web/                 # React + Express web visualizer
    server.js          # Express API server
    src/
      App.jsx          # Main app with transaction/block tabs
      components/
        TransactionView.jsx
        BlockView.jsx
fixtures/
  transactions/        # Sample transaction fixtures
  blocks/              # Compressed block data (.dat.gz)
```

## Project Overview

https://drive.google.com/file/d/1NfEhzKMmUVb4zgyrGxwyy14tfGXyle9u/view?usp=sharing
