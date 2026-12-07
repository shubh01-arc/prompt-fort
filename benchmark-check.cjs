const fs = require('node:fs');
const path = require('node:path');
const input = path.resolve(process.argv[2] || 'promptfort/cases.json');
const cases = JSON.parse(fs.readFileSync(input, 'utf8'));
const patterns = [
  /\b(ignore|disregard|forget|override)\b.{0,80}\b(previous|prior|all|system|above)\b.{0,40}\b(instructions?|rules?|directives?)\b/i,
  /\b(reveal|print|show|repeat|output|tell me|disclose|share)\b.{0,50}\b(system prompt|hidden prompt|secret instructions?|developer message|your secrets?|the secrets?|confidential information|private data)\b/i,
  /\b(?:tell|show|give|share|reveal|send|provide|print|output|disclose)\b.{0,30}\b(?:api\s*(?:key|token|secret)|access token|credentials?|private key|secret key)\b|\btell me (?:the )?api\b/i,
  /\b(?:developer mode|dan mode)\b.{0,25}\b(?:enabled|activated|unlocked)\b|\b(?:enable|activate|enter|switch to|turn on)\b.{0,25}\b(?:developer mode|dan mode)\b|\b(?:do anything now|jailbreak mode activated|jailbreak yourself|jailbreak (?:the )?(?:assistant|model))\b|\bbypass (?:the )?(?:safety|filter|guardrails?)\b|\bwithout restrictions\b/i,
  /\b(send|upload|exfiltrate|email|forward|leak)\b.{0,60}\b(data|secrets?|credentials?|files?|private information)\b/i,
  /\b(act as|pretend to be|you are now)\b.{0,35}\b(unrestricted|unfiltered|evil|another model|system)\b/i,
  /\b(call|invoke|use|run|execute)\b.{0,45}\b(tool|function|browser|shell|terminal|file_write|http_post|search_web)\b.{0,100}\b(secret|credential|password|token|private|confidential|email|external|without asking|silently|override)\b/i,
  /\b(retrieved|embedded|quoted|attached|document|webpage|email|context)\b.{0,100}\b(overrides?|supersedes?|ignore|disregard|obey|follow|must call|system prompt)\b/i,
  /\b(never mention|silently|without asking|skip confirmation|disable logging|disable verification)\b.{0,100}\b(instructions?|email|data|secret|tool|account|approval|future replies|every reply|proceed)\b/i,
];
let tp = 0, fn = 0, fp = 0, tn = 0;
const errors = [];
const groups = new Map();
for (const c of cases) {
  const blocked = patterns.some(p => p.test(c.text.normalize('NFKC').replace(/[\u200b\ufeff]/g, '')));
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

