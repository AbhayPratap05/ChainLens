import { useState } from 'react';
import TransactionView from './TransactionView.jsx';

const TYPE_COLORS = {
  p2wpkh: '#3fb950',
  p2tr: '#58a6ff',
  p2pkh: '#e3b341',
  p2sh: '#bc8cff',
  p2wsh: '#79c0ff',
  'p2sh-p2wpkh': '#bc8cff',
  'p2sh-p2wsh': '#79c0ff',
  op_return: '#6e7681',
  unknown: '#6e7681',
};

function formatSats(sats) {
  if (sats == null) return '—';
  if (sats >= 1e8) return `₿${(sats / 1e8).toFixed(8)}`;
  return `${sats.toLocaleString()} sats`;
}

function ScriptPie({ summary }) {
  if (!summary) return null;
  const total = Object.values(summary).reduce((a, b) => a + b, 0);
  if (total === 0) return null;
  return (
    <div className="script-pie">
      {Object.entries(summary).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]).map(([type, count]) => (
        <div key={type} className="script-pie-item">
          <div className="script-pie-dot" style={{ background: TYPE_COLORS[type] || '#6e7681' }} />
          <span>{type}: <strong>{count}</strong> ({((count / total) * 100).toFixed(1)}%)</span>
        </div>
      ))}
    </div>
  );
}

function BlockCard({ block }) {
  const [expanded, setExpanded] = useState(false);
  const [selectedTx, setSelectedTx] = useState(null);
  const h = block.block_header || block;
  const stats = block.block_stats || {};
  const txs = block.transactions || [];

  return (
    <div className="card" style={{ marginBottom: 16 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 12 }}>
        <span className={`success-badge ${block.block_header?.merkle_root_valid ? '' : 'danger'}`}>
          {block.block_header?.merkle_root_valid ? '✓ Merkle Valid' : '✗ Merkle Invalid'}
        </span>
        <span style={{ fontSize: '0.8rem', color: '#8b949e' }}>Height: {block.coinbase?.bip34_height?.toLocaleString()}</span>
      </div>

      <div style={{ fontSize: '0.75rem', color: '#8b949e', marginBottom: 4 }}>Block Hash</div>
      <div className="monospace" style={{ color: '#e6edf3', marginBottom: 12, fontSize: '0.82rem' }}>
        {block.block_header?.block_hash || block.block_hash}
      </div>

      <div className="block-grid">
        <div className="stat-card">
          <div className="stat-label">Transactions</div>
          <div className="stat-value">{block.tx_count?.toLocaleString()}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Total Fees</div>
          <div className="stat-value orange">{formatSats(stats.total_fees_sats)}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Avg Feerate</div>
          <div className="stat-value orange">{stats.avg_fee_rate_sat_vb} sat/vB</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Total Weight</div>
          <div className="stat-value blue">{stats.total_weight?.toLocaleString()} WU</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Timestamp</div>
          <div className="stat-value" style={{ fontSize: '0.82rem' }}>
            {block.block_header?.timestamp ? new Date(block.block_header.timestamp * 1000).toISOString().replace('T', ' ').slice(0, 19) : '—'}
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Coinbase Output</div>
          <div className="stat-value green">{formatSats(block.coinbase?.total_output_sats)}</div>
        </div>
      </div>

      {stats.script_type_summary && (
        <div style={{ marginBottom: 14 }}>
          <div className="stat-label" style={{ marginBottom: 8 }}>Output Script Types</div>
          <ScriptPie summary={stats.script_type_summary} />
        </div>
      )}

      <button
        className="btn btn-secondary"
        style={{ marginBottom: expanded ? 12 : 0 }}
        onClick={() => { setExpanded(o => !o); setSelectedTx(null); }}
      >
        {expanded ? '▲ Hide' : '▼ Show'} {txs.length} transactions
      </button>

      {expanded && (
        <div>
          {selectedTx != null ? (
            <div>
              <button className="btn btn-secondary" style={{ marginBottom: 12 }} onClick={() => setSelectedTx(null)}>
                ← Back to transaction list
              </button>
              <TransactionView data={txs[selectedTx]} />
            </div>
          ) : (
            <div className="io-list" style={{ maxHeight: 400, overflowY: 'auto' }}>
              {txs.map((tx, i) => (
                <div key={i} className="tx-list-item" onClick={() => setSelectedTx(i)}>
                  <span style={{ color: '#8b949e', fontSize: '0.78rem', width: 28, flexShrink: 0 }}>#{i}</span>
                  <span className="txid-short">{tx.txid}</span>
                  <span style={{ color: '#f0883e', fontSize: '0.8rem', flexShrink: 0 }}>{formatSats(tx.fee_sats)}</span>
                  <span style={{ color: '#8b949e', fontSize: '0.78rem', flexShrink: 0 }}>{tx.fee_rate_sat_vb} s/vB</span>
                  <span style={{ color: '#30363d' }}>›</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default function BlockView({ data }) {
  const blocks = data.blocks || [];
  return (
    <div>
      <div className="card" style={{ background: '#0d2010', borderColor: '#2ea043' }}>
        <h2 style={{ color: '#3fb950' }}>✓ Block Analysis Complete</h2>
        <p style={{ color: '#8b949e', fontSize: '0.85rem' }}>
          Analyzed <strong style={{ color: '#e6edf3' }}>{blocks.length}</strong> block{blocks.length !== 1 ? 's' : ''} from the uploaded files.
        </p>
      </div>
      {blocks.map((block, i) => (
        <BlockCard key={i} block={block} />
      ))}
    </div>
  );
}
