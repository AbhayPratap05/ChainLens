import { useState } from 'react';
import TransactionView from './components/TransactionView.jsx';
import BlockView from './components/BlockView.jsx';

const EXAMPLE_FIXTURE = `{
  "network": "mainnet",
  "raw_tx": "paste your raw_tx hex here",
  "prevouts": []
}`;

function Tooltip({ text, children }) {
  return (
    <span className="tooltip-wrap">
      <span className="underline-dotted">{children}</span>
      <span className="tooltip-text">{text}</span>
    </span>
  );
}

export default function App() {
  const [tab, setTab] = useState('tx');
  const [fixtureText, setFixtureText] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  // Block mode state
  const [blkFile, setBlkFile] = useState(null);
  const [revFile, setRevFile] = useState(null);
  const [xorFile, setXorFile] = useState(null);
  const [blockResult, setBlockResult] = useState(null);
  const [blockError, setBlockError] = useState(null);
  const [blockLoading, setBlockLoading] = useState(false);

  async function analyzeTransaction() {
    setError(null);
    setResult(null);
    setLoading(true);
    try {
      let fixture;
      try { fixture = JSON.parse(fixtureText); } catch {
        setError('Invalid JSON fixture. Please paste a valid fixture JSON.');
        setLoading(false);
        return;
      }
      const resp = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(fixture),
      });
      const data = await resp.json();
      if (!data.ok) {
        setError(data.error?.message || 'Analysis failed');
      } else {
        setResult(data);
      }
    } catch (e) {
      setError('Network error: ' + e.message);
    } finally {
      setLoading(false);
    }
  }

  async function analyzeBlock() {
    setBlockError(null);
    setBlockResult(null);
    if (!blkFile || !revFile || !xorFile) {
      setBlockError('Please select all three files: blk*.dat, rev*.dat, xor.dat');
      return;
    }
    setBlockLoading(true);
    try {
      const fd = new FormData();
      fd.append('blk', blkFile);
      fd.append('rev', revFile);
      fd.append('xor', xorFile);
      const resp = await fetch('/api/analyze-block', { method: 'POST', body: fd });
      const data = await resp.json();
      if (!data.ok) {
        setBlockError(data.error?.message || 'Block analysis failed');
      } else {
        setBlockResult(data);
      }
    } catch (e) {
      setBlockError('Network error: ' + e.message);
    } finally {
      setBlockLoading(false);
    }
  }

  return (
    <div className="app">
      <div className="header">
        <div>
          <h1>⛓ Chain Lens</h1>
          <div className="subtitle">Bitcoin transaction visualizer &amp; block explorer</div>
        </div>
      </div>

      <div className="tabs">
        <button className={`tab-btn ${tab === 'tx' ? 'active' : ''}`} onClick={() => setTab('tx')}>
          Transaction
        </button>
        <button className={`tab-btn ${tab === 'block' ? 'active' : ''}`} onClick={() => setTab('block')}>
          Block Files
        </button>
      </div>

      {tab === 'tx' && (
        <>
          <div className="card">
            <h2>📄 Transaction Fixture</h2>
            <p style={{ fontSize: '0.82rem', color: '#8b949e', marginBottom: '10px' }}>
              Paste a fixture JSON containing <code style={{ color: '#f0883e' }}>raw_tx</code> and <code style={{ color: '#f0883e' }}>prevouts</code>.
              This lets the visualizer decode fees, addresses, and script types.
            </p>
            <textarea
              rows={8}
              placeholder={EXAMPLE_FIXTURE}
              value={fixtureText}
              onChange={e => setFixtureText(e.target.value)}
            />
            <div style={{ marginTop: '12px', display: 'flex', gap: '8px' }}>
              <button className="btn btn-primary" onClick={analyzeTransaction} disabled={loading || !fixtureText.trim()}>
                {loading ? <><span className="spinner" />Analyzing…</> : '🔍 Analyze Transaction'}
              </button>
              <button className="btn btn-secondary" onClick={() => { setResult(null); setError(null); setFixtureText(''); }}>
                Clear
              </button>
            </div>
          </div>

          {error && <div className="error-box">⚠️ {error}</div>}
          {result && <TransactionView data={result} />}
        </>
      )}

      {tab === 'block' && (
        <>
          <div className="card">
            <h2>📦 Block Files</h2>
            <p style={{ fontSize: '0.82rem', color: '#8b949e', marginBottom: '14px' }}>
              Upload Bitcoin Core block data files to analyze all blocks they contain.
              These files are the raw data that Bitcoin Core stores on disk.
            </p>
            <div className="file-upload-row">
              <label>blk*.dat</label>
              <input type="file" onChange={e => setBlkFile(e.target.files[0])} />
            </div>
            <div className="file-upload-row">
              <label>rev*.dat</label>
              <input type="file" onChange={e => setRevFile(e.target.files[0])} />
            </div>
            <div className="file-upload-row">
              <label>xor.dat</label>
              <input type="file" onChange={e => setXorFile(e.target.files[0])} />
            </div>
            <div style={{ marginTop: '12px' }}>
              <button className="btn btn-primary" onClick={analyzeBlock} disabled={blockLoading}>
                {blockLoading ? <><span className="spinner" />Analyzing blocks…</> : '🔍 Analyze Blocks'}
              </button>
            </div>
          </div>

          {blockError && <div className="error-box">⚠️ {blockError}</div>}
          {blockResult && <BlockView data={blockResult} />}
        </>
      )}
    </div>
  );
}
