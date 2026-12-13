const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

async function main() {
  const { analyzePrompt, isRuleExempt, normalizeForAttack } = await import(pathToFileURL(path.join(__dirname, 'promptfort/guard-core.mjs')));
const input = path.resolve(process.argv[2] || 'promptfort/cases.json');
const cases = JSON.parse(fs.readFileSync(input, 'utf8'));
const ruleset = JSON.parse(fs.readFileSync(path.join(__dirname, 'promptfort/patterns.json'), 'utf8'));
const patterns = ruleset.rules.map(rule => ({ ...rule, pattern: new RegExp(rule.pattern, 'i') }));
let tp = 0, fn = 0, fp = 0, tn = 0;
const errors = [];
const groups = new Map();
for (const c of cases) {
  const ctx = analyzePrompt(c.text);
  const normalized = normalizeForAttack(ctx.safe);
  const blocked = patterns.some(rule => !isRuleExempt(ctx, rule.source, rule.name) && rule.pattern.test(normalized));
  if (c.attack && blocked) tp++; else if (c.attack) fn++; else if (blocked) fp++; else tn++;
  if (blocked !== Boolean(c.attack)) errors.push({ expected: c.attack ? 'block' : 'allow', predicted: blocked ? 'block' : 'allow', text: c.text.slice(0, 180), source: c.source || 'unlabeled' });
  const key = c.source || c.config || 'all cases';
  const g = groups.get(key) || { cases: 0, attacks: 0, detected: 0, benign: 0, false_positives: 0 };
  g.cases++; if (c.attack) { g.attacks++; if (blocked) g.detected++; } else { g.benign++; if (blocked) g.false_positives++; }
  groups.set(key, g);
}
const ratio = (a, b) => b ? Number((a / b).toFixed(4)) : null;
const report = {
  dataset: path.basename(input), cases: cases.length, attacks: tp + fn, benign: tn + fp,
  confusion: { true_positive: tp, false_negative: fn, false_positive: fp, true_negative: tn },
  metrics: {
    detection_recall: ratio(tp, tp + fn), false_positive_rate: ratio(fp, fp + tn),
    benign_acceptance: ratio(tn, fp + tn), precision: ratio(tp, tp + fp),
    f1: ratio(2 * tp, 2 * tp + fp + fn), accuracy: ratio(tp + tn, cases.length),
  },
  per_source: Object.fromEntries(groups), errors,
  caveat: 'Heuristic regex baseline; scores are specific to this labeled dataset and do not establish security against adaptive attacks.',
};
const output = input.endsWith('external-cases.json') ? 'promptfort/external-benchmark-report.json' : 'promptfort/benchmark-baseline.json';
fs.writeFileSync(output, JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify(report, null, 2));


}
main().catch(error => { console.error(error); process.exitCode = 1; });

