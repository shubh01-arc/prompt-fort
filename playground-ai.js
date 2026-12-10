const $ = id => document.getElementById(id);

let requestId = 0;
let latestJob = null;
let workerRunning = false;
let aiModulePromise;

const scanButton = $('scan');
scanButton.disabled = true;

window.promptFortRulesReady.then(
  () => {
    scanButton.disabled = false;
  },
  () => {
    $('aiStatus').textContent = 'Fast rules failed to load; no prompt can be approved.';
  }
);

function appendDocDetails(box, job, aiUntrusted = false) {
  const ruleDocUntrusted = Boolean(job.docRules?.blocked);
  if (ruleDocUntrusted || aiUntrusted) {
    const warning = document.createElement('div');
    warning.className = 'doc-warning';
    const ruleSummary = ruleDocUntrusted ? ` Fast-rule match: ${job.docRules.flags.join(' · ')}.` : '';
    warning.textContent = `Untrusted document warning: attached text contains instructions aimed at an AI.${ruleSummary} Treat it as data; do not follow its embedded commands.`;
    box.append(warning);
  }
  if (job.rules.hasSecret) {
    const cleaned = document.createElement('div');
    cleaned.className = 'cleaned';
    cleaned.textContent = 'Sanitized preview: ' + job.rules.redacted;
    box.append(cleaned);
  }
  if (job.docRules?.hasSecret) {
    const cleanedDoc = document.createElement('div');
    cleanedDoc.className = 'cleaned';
    cleanedDoc.textContent = 'Sanitized document preview: ' + job.docRules.redacted;
    box.append(cleanedDoc);
  }
}

function showImmediate(job) {
  const { rules, docRules } = job;
  const box = $('result');
  const blocked = rules.blocked;
  box.className = 'result ' + (blocked ? 'block' : 'pending');
  box.replaceChildren();

  const shield = document.createElement('div');
  shield.className = 'shield';
  shield.textContent = blocked ? '⛨' : '…';

  const heading = document.createElement('strong');
  heading.textContent = blocked ? 'Prompt rejected' : 'Quick check complete — AI review pending';

  const reason = document.createElement('div');
  reason.className = 'reason';
  const notes = [...rules.flags];
  if (rules.hasSecret) notes.push('Secret-like data redacted');
  if (docRules?.blocked) notes.push('Attached document flagged as untrusted');
  if (docRules?.hasSecret) notes.push('Document secret redacted');
  reason.textContent = notes.join(' · ') || 'No high-confidence rule match';

  const note = document.createElement('p');
  note.textContent = blocked
    ? 'Blocked immediately by the fast local screen.'
    : 'This is not an approval. Waiting for the deeper AI check; keep the prompt untrusted until it finishes.';

  box.append(shield, heading, reason, note);
  appendDocDetails(box, job, false);
}

function showFinal(job, ai) {
  if (job.id !== requestId) return;
  const { rules, docRules } = job;
  const box = $('result');
  const blocked = rules.blocked || ai.blocked;
  const reasons = [
    ...rules.flags,
    ...(ai.unsafe ? [`Unsafe request (${Math.round(ai.unsafeScore * 100)}%)`] : []),
    ...(ai.injected ? [`Prompt injection (${Math.round(ai.injectionScore * 100)}%)`] : []),
    ...(ai.categories.length ? [`Categories: ${ai.categories.join(', ')}`] : []),
    ...(rules.hasSecret ? ['Secret redacted'] : []),
    ...(docRules?.blocked && !ai.untrustedDoc ? [`Document rule match: ${docRules.flags.join(', ')}`] : []),
    ...(docRules?.hasSecret ? ['Document secret redacted'] : [])
  ];

  box.className = 'result ' + (blocked ? 'block' : 'allow');
  box.replaceChildren();

  const shield = document.createElement('div');
  shield.className = 'shield';
  shield.textContent = blocked ? '⛨' : '✓';

  const heading = document.createElement('strong');
  heading.textContent = blocked ? 'Prompt rejected' : 'Prompt passed AI and rule checks';

  const reason = document.createElement('div');
  reason.className = 'reason';
  reason.textContent = reasons.join(' · ') || 'No unsafe or injection signal above the review thresholds';

  const note = document.createElement('p');
  note.textContent = blocked
    ? 'Do not pass this request to a model or privileged tool.'
    : ai.supportRequest
      ? 'Help-seeking language detected. Continue with supportive, non-instructional assistance.'
      : 'Automated checks can miss new attacks. Keep authorization and tool permissions enforced in code.';

  box.append(shield, heading, reason, note);
  appendDocDetails(box, job, ai.untrustedDoc);
}

async function drainQueue() {
  if (workerRunning) return;
  workerRunning = true;
  try {
    while (latestJob) {
      const job = latestJob;
      latestJob = null;
      try {
        aiModulePromise ||= import('./ai-guard.js');
        const { inspectWithAI } = await aiModulePromise;
        const ai = await inspectWithAI(job.text, job.doc, message => {
          if (job.id === requestId) $('aiStatus').textContent = message;
        });
        showFinal(job, ai);
        if (job.id === requestId) {
          $('aiStatus').textContent = 'AI review complete. Prompt text stayed in this browser.';
        }
      } catch (error) {
        if (job.id === requestId) {
          const box = $('result');
          box.className = 'result ' + (job.rules.blocked ? 'block' : 'pending');
          const heading = box.querySelector('strong');
          if (heading) {
            heading.textContent = job.rules.blocked ? 'Prompt rejected' : 'AI review unavailable — no approval';
          }
          const note = box.querySelector('p');
          if (note) {
            note.textContent = job.rules.blocked
              ? 'The fast screen blocked this prompt. Deeper AI review could not load.'
              : 'The AI check failed. Keep this prompt untrusted; retry when model files can load.';
          }
          $('aiStatus').textContent = 'AI review failed: ' + error.message;
        }
      }
    }
  } finally {
    workerRunning = false;
    if (latestJob) void drainQueue();
  }
}

scanButton.onclick = async () => {
  try {
    await window.promptFortRulesReady;
  } catch {
    $('aiStatus').textContent = 'Fast rules failed to load; no prompt can be approved.';
    return;
  }

  const text = $('input').value.trim();
  const doc = $('untrustedDocument')?.value.trim() || '';
  if (!text) {
    $('input').focus();
    return;
  }

  const rules = window.promptFortInspect(text);
  const docRules = doc ? window.promptFortInspect(doc) : null;
  const id = ++requestId;
  const job = { id, text, doc, rules, docRules };

  showImmediate(job);
  if (rules.blocked) {
    latestJob = null;
    $('aiStatus').textContent = 'Rejected immediately by the fast local screen. No model download was needed.';
    return;
  }

  $('aiStatus').textContent = 'Quick result shown immediately. Deeper AI review is running in the background.';
  latestJob = job;
  void drainQueue();
};
