import express from 'express';
import { execFile } from 'child_process';
import { writeFileSync, readFileSync, mkdirSync, rmSync, existsSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { tmpdir } from 'os';
import { createRequire } from 'module';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, '..', '..');

// Dynamic import for multer (CommonJS compat)
const require = createRequire(import.meta.url);
const multer = require('multer');

const app = express();
app.use(express.json({ limit: '10mb' }));

const PORT = process.env.PORT || 3000;

// Serve built frontend
const distPath = join(__dirname, 'dist');
if (existsSync(distPath)) {
  app.use(express.static(distPath));
}

// Health check
app.get('/api/health', (req, res) => {
  res.json({ ok: true });
});

// Analyze a single transaction fixture
app.post('/api/analyze', (req, res) => {
  const fixture = req.body;
  if (!fixture || !fixture.raw_tx) {
    return res.status(400).json({ ok: false, error: { code: 'BAD_REQUEST', message: 'Missing fixture body' } });
  }

  const tmpDir = join(tmpdir(), `chain-lens-${Date.now()}`);
  mkdirSync(tmpDir, { recursive: true });
  const fixturePath = join(tmpDir, 'fixture.json');
  const outDir = join(tmpDir, 'out');
  mkdirSync(outDir, { recursive: true });

  writeFileSync(fixturePath, JSON.stringify(fixture));

  const cliPath = join(ROOT, 'cli.sh');
  execFile('bash', [cliPath, fixturePath], { cwd: ROOT, timeout: 60000, env: { ...process.env, OUT_DIR: outDir } }, (err, stdout, stderr) => {
    try {
      rmSync(tmpDir, { recursive: true, force: true });
    } catch {}

    if (err && err.code !== 0 && !stdout) {
      return res.status(400).json({ ok: false, error: { code: 'CLI_ERROR', message: stderr || err.message } });
    }
    try {
      const result = JSON.parse(stdout);
      return res.json(result);
    } catch {
      return res.status(500).json({ ok: false, error: { code: 'PARSE_ERROR', message: 'CLI output was not valid JSON: ' + stdout.slice(0, 200) } });
    }
  });
});

// Block file upload and analysis
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 200 * 1024 * 1024 } });
app.post('/api/analyze-block', upload.fields([
  { name: 'blk', maxCount: 1 },
  { name: 'rev', maxCount: 1 },
  { name: 'xor', maxCount: 1 },
]), (req, res) => {
  if (!req.files || !req.files.blk || !req.files.rev || !req.files.xor) {
    return res.status(400).json({ ok: false, error: { code: 'BAD_REQUEST', message: 'Must upload blk, rev, and xor files' } });
  }

  const tmpDir = join(tmpdir(), `chain-lens-block-${Date.now()}`);
  mkdirSync(tmpDir, { recursive: true });
  const outDir = join(tmpDir, 'out');
  mkdirSync(outDir, { recursive: true });

  const blkPath = join(tmpDir, 'blk.dat');
  const revPath = join(tmpDir, 'rev.dat');
  const xorPath = join(tmpDir, 'xor.dat');

  writeFileSync(blkPath, req.files.blk[0].buffer);
  writeFileSync(revPath, req.files.rev[0].buffer);
  writeFileSync(xorPath, req.files.xor[0].buffer);

  const cliPath = join(ROOT, 'cli.sh');
  execFile('bash', [cliPath, '--block', blkPath, revPath, xorPath], { cwd: ROOT, timeout: 120000, env: { ...process.env, OUT_DIR: outDir } }, (err, stdout, stderr) => {
    // Read output JSON files
    const results = [];
    try {
      const files = require('fs').readdirSync(outDir).filter(f => f.endsWith('.json'));
      for (const f of files) {
        try {
          const data = JSON.parse(readFileSync(join(outDir, f), 'utf8'));
          results.push(data);
        } catch {}
      }
    } catch {}

    try {
      rmSync(tmpDir, { recursive: true, force: true });
    } catch {}

    if (results.length === 0 && err) {
      return res.status(400).json({ ok: false, error: { code: 'CLI_ERROR', message: stderr || err.message } });
    }
    return res.json({ ok: true, blocks: results });
  });
});

// Fallback to index.html for SPA routing
if (existsSync(distPath)) {
  app.get('*', (req, res) => {
    res.sendFile(join(distPath, 'index.html'));
  });
} else {
  app.get('/', (req, res) => {
    res.send(`<!DOCTYPE html><html><body><h1>Chain Lens</h1><p>Frontend not built. Run: cd src/web && npm run build</p></body></html>`);
  });
}

app.listen(PORT, '127.0.0.1', () => {
  console.log(`http://127.0.0.1:${PORT}`);
});
