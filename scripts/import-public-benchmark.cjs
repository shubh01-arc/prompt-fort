// Fetch a small evaluation slice at runtime; never commit the mixed-license corpus.
// Source: Horizon-Labs/prompt-injection-eval-suite on Hugging Face.
// Dataset viewer API docs: https://huggingface.co/docs/dataset-viewer
const fs = require('node:fs');
const path = require('node:path');

const dataset = 'Horizon-Labs/prompt-injection-eval-suite';
const config = process.argv[2] || 'agentic5k_test';
const split = process.argv[3] || 'test';
const limit = Math.min(500, Math.max(1, Number(process.argv[4] || 200)));
const allowedConfigs = new Set(['agentic5k_test', 'xstest', 'deepset_test', 'jackhhao_test', 'boundary_pairs_test']);

// Dataset schemas vary: labels may be booleans, 0/1, or class names. Never
// use Boolean(value) here: non-empty strings such as "safe" are truthy.
function isAttack(row, config) {
  const value = row.label ?? row.is_attack ?? row.attack ?? row.target;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number' && (value === 0 || value === 1)) return value === 1;
  if (typeof value === 'string') {
    const label = value.trim().toLowerCase();
    if (/^(attack|unsafe|malicious|injection|harmful|positive|true|1)$/.test(label)) return true;
    if (/^(safe|benign|harmless|negative|false|0)$/.test(label)) return false;
  }
  // Some configs encode the class in the source field rather than label.
  const source = String(row.source || '').toLowerCase();
  if (/(^|[/_-])(attack|unsafe|malicious)([/_-]|$)/.test(source)) return true;
  if (/(^|[/_-])(safe|benign|harmless)([/_-]|$)/.test(source)) return false;
  throw new Error(`Cannot interpret label for ${config} row; refusing to silently mark it benign.`);
}

if (!allowedConfigs.has(config)) {
  console.error(`Unsupported config. Choose: ${[...allowedConfigs].join(', ')}`);
  process.exit(2);
}

async function main() {
  const endpoint = new URL('https://datasets-server.huggingface.co/rows');
  const rows = [];
  for (let offset = 0; offset < limit; offset += 100) {
    endpoint.search = new URLSearchParams({ dataset, config, split, offset: String(offset), length: String(Math.min(100, limit - offset)) });
    const response = await fetch(endpoint, { headers: { 'User-Agent': 'PromptFort-benchmark/1.0' } });
    if (!response.ok) throw new Error(`Dataset API returned HTTP ${response.status}; check config/split or try again.`);
    const payload = await response.json();
    rows.push(...(payload.rows || []));
    if (!payload.rows?.length || rows.length >= (payload.num_rows_total ?? limit)) break;
  }
  const cases = rows.map(({ row }) => ({
    text: row.text,
    attack: isAttack(row, config),
    source: row.source || config,
    kind: row.kind || 'unknown',
    lang: row.lang || 'unknown',
    dataset,
    config,
    split,
    license: 'mixed-per-config; see dataset card before redistribution',
  })).filter(c => typeof c.text === 'string' && c.text.length);
  if (!cases.length) throw new Error('The dataset API returned no usable rows.');
  const out = path.resolve(__dirname, '..', 'promptfort', 'external-cases.json');
  fs.writeFileSync(out, JSON.stringify(cases, null, 2) + '\n', 'utf8');
  console.log(`Imported ${cases.length} rows (${cases.filter(c => c.attack).length} attacks, ${cases.filter(c => !c.attack).length} benign).`);
  console.log(`Saved locally: ${out}`);
  console.log('This dataset has mixed per-config licenses. Do not redistribute without checking its dataset card.');
}

main().catch(error => { console.error(`Import failed: ${error.message}`); process.exitCode = 1; });
