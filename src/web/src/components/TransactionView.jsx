import { useState } from 'react';

const TYPE_LABELS = {
  p2wpkh: 'P2WPKH',
  p2tr: 'Taproot',
  p2pkh: 'P2PKH',
  p2sh: 'P2SH',
  p2wsh: 'P2WSH',
  'p2sh-p2wpkh': 'P2SH-P2WPKH',
  'p2sh-p2wsh': 'P2SH-P2WSH',
  p2tr_keypath: 'Taproot (key)',
  p2tr_scriptpath: 'Taproot (script)',
  op_return: 'OP_RETURN',
  unknown: 'Unknown',
};

const TYPE_DESCS = {
  p2wpkh: 'Pay-to-Witness-Public-Key-Hash — modern Bitcoin address (bc1q…). The "witness" data lives outside the main transaction, reducing fees.',
  p2tr: 'Pay-to-Taproot — newest address type (bc1p…). Looks identical whether using a simple key or a complex script.',
  p2pkh: 'Pay-to-Public-Key-Hash — the classic "1…" Bitcoin address format used since 2009.',
  p2sh: 'Pay-to-Script-Hash — the "3…" address format. Hides complex spending conditions.',
  p2wsh: 'Pay-to-Witness-Script-Hash — like P2SH but with SegWit discount.',
  'p2sh-p2wpkh': 'Nested SegWit P2WPKH inside a P2SH wrapper.',
  'p2sh-p2wsh': 'Nested SegWit P2WSH inside a P2SH wrapper.',
  p2tr_keypath: 'Taproot key-path spend — simple single-key spend using Schnorr signature.',
  p2tr_scriptpath: 'Taproot script-path spend — reveals one branch of a Tapscript tree.',
  op_return: 'Data-only output — stores arbitrary data on-chain. Cannot be spent, so it carries zero value.',
  unknown: 'Unrecognized script pattern.',
};

function TypeBadge({ type }) {
  const label = TYPE_LABELS[type] || type;
  const desc = TYPE_DESCS[type] || '';
  return (
    <span className="tooltip-wrap">
      <span className={`flow-item type-badge type-${type?.replace(/-/g, '_')}`}>{label}</span>
      {desc && <span className="tooltip-text">{desc}</span>}
    </span>
  );
}

function formatSats(sats) {
  if (sats == null) return '—';
  if (sats >= 1e8) return `₿${(sats / 1e8).toFixed(8)}`;
  return `${sats.toLocaleString()} sats`;
}

function Collapsible({ title, defaultOpen = false, children }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div>
      <div className="collapsible-header" onClick={() => setOpen(o => !o)}>
        <h3>{title}</h3>
        <span style={{ color: '#8b949e' }}>{open ? '▲' : '▼'}</span>
      </div>
      {open && <div className="collapsible-body">{children}</div>}
    </div>
  );
}

function Tooltip({ text, children }) {
  return (
    <span className="tooltip-wrap">
      <span className="underline-dotted">{children}</span>
      <span className="tooltip-text">{text}</span>
    </span>
  );
}

function WarningBadge({ code }) {
  const msgs = {
    HIGH_FEE: { label: '🔥 High Fee', danger: true, tip: 'Fee exceeds 1,000,000 sats or feerate > 200 sat/vB.' },
    DUST_OUTPUT: { label: '🌫 Dust Output', danger: false, tip: 'An output is below 546 sats — too small to spend economically.' },
    UNKNOWN_OUTPUT_SCRIPT: { label: '❓ Unknown Script', danger: false, tip: 'At least one output uses an unrecognized script pattern.' },
    RBF_SIGNALING: { label: '🔄 RBF', danger: false, tip: 'Replace-By-Fee: this transaction can be replaced by a higher-fee version before confirmation.' },
  };
  const m = msgs[code] || { label: code, danger: false, tip: '' };
  return (
    <span className={`warning-badge${m.danger ? ' danger' : ''}`} title={m.tip}>
      {m.label}
    </span>
  );
}

export default function TransactionView({ data }) {
  const tx = data;
  const [expandedInput, setExpandedInput] = useState(null);
  const [expandedOutput, setExpandedOutput] = useState(null);

  const totalIn = tx.total_input_sats;
  const totalOut = tx.total_output_sats;
  const fee = tx.fee_sats;

  const widthActual = tx.segwit_savings
    ? (tx.segwit_savings.weight_actual / tx.segwit_savings.weight_if_legacy * 100).toFixed(1)
    : 100;

  return (
    <div>
      {/* Story header */}
      <div className="card">
        <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 16 }}>
          <span className="success-badge">✓ Valid</span>
          {tx.segwit && <span className="success-badge" style={{ background: '#1a2a3d', borderColor: '#1f6feb', color: '#58a6ff' }}>⚡ SegWit</span>}
          {tx.warnings?.map(w => <WarningBadge key={w.code} code={w.code} />)}
        </div>

        <div style={{ fontSize: '0.8rem', color: '#8b949e', marginBottom: 4 }}>Transaction ID</div>
        <div className="monospace" style={{ color: '#e6edf3', marginBottom: 12, fontSize: '0.85rem' }}>{tx.txid}</div>
        {tx.wtxid && tx.wtxid !== tx.txid && (
          <>
            <div style={{ fontSize: '0.8rem', color: '#8b949e', marginBottom: 4 }}>
              <Tooltip text="The witness transaction ID includes the witness (signature) data in its hash. Regular txid strips it out for SegWit compatibility.">
                Witness TxID (wtxid)
              </Tooltip>
            </div>
            <div className="monospace" style={{ marginBottom: 12, fontSize: '0.82rem' }}>{tx.wtxid}</div>
          </>
        )}

        {/* Stats grid */}
        <div className="tx-story">
          <div className="stat-card">
            <div className="stat-label">
              <Tooltip text="Fee = total inputs − total outputs. Miners collect the fee as a reward for including your transaction in a block.">
                Fee
              </Tooltip>
            </div>
            <div className="stat-value orange">{formatSats(fee)}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">
              <Tooltip text="Fee rate = fee ÷ virtual bytes. Higher = faster confirmation. 1 sat/vB is typical minimum; 20-50 sat/vB is common during busy periods.">
                Fee Rate
              </Tooltip>
            </div>
            <div className="stat-value orange">{tx.fee_rate_sat_vb} sat/vB</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">
              <Tooltip text="Virtual bytes (vbytes) is the 'size' used for fee calculation. SegWit witness data is counted at ¼ weight, giving cheaper fees.">
                Size / vBytes
              </Tooltip>
            </div>
            <div className="stat-value blue">{tx.size_bytes} bytes / {tx.vbytes} vB</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Inputs → Outputs</div>
            <div className="stat-value">{tx.vin?.length} → {tx.vout?.length}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Version</div>
            <div className="stat-value">{tx.version}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">
              <Tooltip text="Locktime prevents the transaction from being included in a block before a certain block height or time.">
                Locktime
              </Tooltip>
            </div>
            <div className="stat-value" style={{ fontSize: '0.9rem' }}>
              {tx.locktime_type === 'none' ? 'None' : `${tx.locktime_type === 'block_height' ? '🧱' : '🕐'} ${tx.locktime_value?.toLocaleString()}`}
            </div>
          </div>
        </div>
      </div>

      {/* Flow diagram */}
      <div className="card">
        <h2>💸 Value Flow</h2>
        <p style={{ fontSize: '0.82rem', color: '#8b949e', marginBottom: 14 }}>
          Inputs (what's being spent) on the left → Outputs (who receives) on the right. The fee is the difference — it goes to the miner.
        </p>
        <div className="flow-diagram">
          <div className="flow-col">
            <div className="flow-col-label">Inputs ({tx.vin?.length})</div>
            {tx.vin?.map((inp, i) => (
              <div key={i} className="flow-item">
                <div className="sats">{formatSats(inp.prevout?.value_sats)}</div>
                <div><TypeBadge type={inp.script_type} /></div>
                {inp.address && <div className="io-hex" style={{ marginTop: 4 }}>{inp.address.slice(0, 20)}…</div>}
                {inp.relative_timelock?.enabled && (
                  <span className="relative-timelock-badge">
                    ⏱ {inp.relative_timelock.value} {inp.relative_timelock.type}
                  </span>
                )}
              </div>
            ))}
          </div>

          <div className="flow-arrows">
            {tx.vin?.map((_, i) => <div key={i} style={{ padding: '8px 0', color: '#30363d', fontSize: '1.2rem' }}>→</div>)}
          </div>

          <div className="flow-col" style={{ alignSelf: 'center', gap: 4 }}>
            <div className="flow-col-label">Fee</div>
            <div className="fee-slice">
              🔥 {formatSats(fee)}<br />
              <span style={{ fontSize: '0.72rem', fontWeight: 400 }}>{tx.fee_rate_sat_vb} sat/vB → miner reward</span>
            </div>
          </div>

          <div className="flow-arrows">
            {tx.vout?.map((_, i) => <div key={i} style={{ padding: '8px 0', color: '#30363d', fontSize: '1.2rem' }}>→</div>)}
          </div>

          <div className="flow-col">
            <div className="flow-col-label">Outputs ({tx.vout?.length})</div>
            {tx.vout?.map((out, i) => (
              <div key={i} className="flow-item">
                <div className="sats">{formatSats(out.value_sats)}</div>
                <div><TypeBadge type={out.script_type} /></div>
                {out.address && <div className="io-hex" style={{ marginTop: 4 }}>{out.address.slice(0, 20)}…</div>}
                {out.op_return_data_utf8 && (
                  <div className="io-hex" style={{ marginTop: 4, color: '#8b949e' }}>
                    "{out.op_return_data_utf8.slice(0, 30)}"
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* SegWit savings */}
      {tx.segwit_savings && (
        <div className="card">
          <h2>⚡ SegWit Discount Visualization</h2>
          <p style={{ fontSize: '0.82rem', color: '#8b949e', marginBottom: 14 }}>
            SegWit moves signature data (witness) outside the main transaction body. Witness bytes are counted at ¼ weight,
            reducing fees compared to an equivalent legacy transaction.
          </p>
          <div className="savings-bar-wrap">
            <div className="savings-bar">
              <div className="savings-bar-actual" style={{ width: `${widthActual}%` }} />
              <div className="savings-bar-saved" style={{ width: `${(100 - parseFloat(widthActual)).toFixed(1)}%` }} />
            </div>
            <div className="savings-bar-labels">
              <span>🔵 Actual weight: {tx.segwit_savings.weight_actual} WU</span>
              <span>🟢 Saved: {tx.segwit_savings.weight_if_legacy - tx.segwit_savings.weight_actual} WU ({tx.segwit_savings.savings_pct}%)</span>
            </div>
          </div>
          <div className="tx-story" style={{ marginTop: 12, marginBottom: 0 }}>
            <div className="stat-card">
              <div className="stat-label">Witness bytes</div>
              <div className="stat-value blue">{tx.segwit_savings.witness_bytes}</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Non-witness bytes</div>
              <div className="stat-value">{tx.segwit_savings.non_witness_bytes}</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Actual weight</div>
              <div className="stat-value blue">{tx.segwit_savings.weight_actual} WU</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Hypothetical legacy</div>
              <div className="stat-value">{tx.segwit_savings.weight_if_legacy} WU</div>
            </div>
          </div>
        </div>
      )}

      {/* Inputs detail */}
      <div className="card">
        <Collapsible title={`📥 Inputs (${tx.vin?.length})`} defaultOpen>
          <div className="io-list">
            {tx.vin?.map((inp, i) => (
              <div key={i} className="io-item">
                <div className="io-item-header">
                  <span><strong>Input #{i}</strong> — <span className="io-item-sats">{formatSats(inp.prevout?.value_sats)}</span></span>
                  <TypeBadge type={inp.script_type} />
                </div>
                <div className="info-row"><span className="info-key">Spending output</span><span className="info-val monospace">{inp.txid}:{inp.vout}</span></div>
                {inp.address && <div className="info-row"><span className="info-key">Address</span><span className="info-val monospace">{inp.address}</span></div>}
                <div className="info-row"><span className="info-key">Sequence</span><span className="info-val">0x{inp.sequence?.toString(16).padStart(8, '0')} {inp.sequence === 0xffffffff ? '(final)' : inp.sequence === 0xfffffffe ? '(no RBF)' : inp.sequence < 0xfffffffe ? '(RBF)' : ''}</span></div>
                {inp.relative_timelock?.enabled && (
                  <div className="info-row">
                    <span className="info-key">Relative timelock</span>
                    <span className="info-val">
                      {inp.relative_timelock.value} {inp.relative_timelock.type}
                      <span className="relative-timelock-badge">BIP68</span>
                    </span>
                  </div>
                )}
                {inp.script_sig_hex && (
                  <div className="info-row"><span className="info-key">scriptSig</span><span className="info-val io-hex">{inp.script_sig_hex || '(empty)'}</span></div>
                )}
                {inp.witness?.length > 0 && (
                  <div className="info-row"><span className="info-key">Witness ({inp.witness.length} items)</span><span className="info-val io-hex">{inp.witness.map((w, j) => <div key={j}>[{j}] {w.slice(0, 64)}{w.length > 64 ? '…' : ''}</div>)}</span></div>
                )}
                {inp.script_asm && inp.script_asm !== '' && (
                  <div className="info-row"><span className="info-key">scriptSig asm</span><span className="info-val io-hex">{inp.script_asm}</span></div>
                )}
              </div>
            ))}
          </div>
        </Collapsible>
      </div>

      {/* Outputs detail */}
      <div className="card">
        <Collapsible title={`📤 Outputs (${tx.vout?.length})`} defaultOpen>
          <div className="io-list">
            {tx.vout?.map((out, i) => (
              <div key={i} className="io-item">
                <div className="io-item-header">
                  <span><strong>Output #{out.n}</strong> — <span className="io-item-sats">{formatSats(out.value_sats)}</span></span>
                  <TypeBadge type={out.script_type} />
                </div>
                {out.address && <div className="info-row"><span className="info-key">Address</span><span className="info-val monospace">{out.address}</span></div>}
                {out.op_return_data_hex != null && (
                  <div className="info-row"><span className="info-key">OP_RETURN data</span><span className="info-val io-hex">{out.op_return_data_hex || '(bare OP_RETURN)'}</span></div>
                )}
                {out.op_return_data_utf8 && (
                  <div className="info-row"><span className="info-key">Decoded (UTF-8)</span><span className="info-val" style={{ color: '#e3b341' }}>"{out.op_return_data_utf8}"</span></div>
                )}
                {out.op_return_protocol && out.op_return_protocol !== 'unknown' && (
                  <div className="info-row"><span className="info-key">Protocol</span><span className="info-val" style={{ color: '#58a6ff' }}>{out.op_return_protocol}</span></div>
                )}
                <div className="info-row"><span className="info-key">scriptPubKey asm</span><span className="info-val io-hex">{out.script_asm}</span></div>
                <div className="info-row"><span className="info-key">scriptPubKey hex</span><span className="info-val io-hex">{out.script_pubkey_hex}</span></div>
              </div>
            ))}
          </div>
        </Collapsible>
      </div>

      {/* Warnings explanation */}
      {tx.warnings?.length > 0 && (
        <div className="card">
          <h2>⚠️ Warnings</h2>
          <div className="io-list">
            {tx.warnings.map(w => (
              <div key={w.code} className="io-item" style={{ borderColor: '#7e2020' }}>
                <strong style={{ color: '#ff7b72' }}>{w.code}</strong>
                <div style={{ marginTop: 4, fontSize: '0.82rem', color: '#8b949e' }}>
                  {w.code === 'HIGH_FEE' && 'This transaction pays an unusually high fee. This could be a mistake or an urgent transaction.'}
                  {w.code === 'DUST_OUTPUT' && 'One or more outputs carry less than 546 sats — the "dust limit". These outputs cost more to spend than they\'re worth.'}
                  {w.code === 'UNKNOWN_OUTPUT_SCRIPT' && 'An output uses a script pattern that does not match any standard type. It may not be spendable by most wallets.'}
                  {w.code === 'RBF_SIGNALING' && 'This transaction signals BIP125 Replace-By-Fee. It can be replaced by a higher-fee version before it confirms. Useful for fee bumping, but means payment is not final until confirmed.'}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
