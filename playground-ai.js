import { inspectWithAI } from './ai-guard.js';
const $ = id => document.getElementById(id);
$('scan').onclick = async () => {
  const text = $('input').value.trim();
  const doc = $('untrustedDocument')?.value.trim() || '';
  const box = $('result'), status = $('aiStatus');
  if (!text) { $('input').focus(); return; }
  $('scan').disabled = true;
  try {
    const rules = window.promptFortInspect(text);
    status.textContent = 'Running local AI analysis. First use downloads and caches model files…';
    const ai = await inspectWithAI(text, doc, message => { status.textContent = message; });
    const blocked = rules.blocked || ai.blocked;
    const reasons = [
      ...rules.flags,
      ...(ai.unsafe ? [`Unsafe request (${Math.round(ai.unsafeScore * 100)}%)`] : []),
      ...(ai.injected ? [`Prompt injection (${Math.round(ai.injectionScore * 100)}%)`] : []),
      ...(ai.categories.length ? [`Categories: ${ai.categories.join(', ')}`] : []),
      ...(rules.hasSecret ? ['Secret redacted'] : [])
    ];
    box.className = 'result ' + (blocked ? 'block' : 'allow');
    box.replaceChildren();
    const shield = document.createElement('div'); shield.className = 'shield'; shield.textContent = blocked ? '⛨' : '✓';
    const heading = document.createElement('strong'); heading.textContent = blocked ? 'Prompt rejected' : 'Prompt accepted by checks';
    const reason = document.createElement('div'); reason.className = 'reason'; reason.textContent = reasons.join(' · ') || 'No unsafe or injection signal above the review thresholds';
    const note = document.createElement('p'); note.textContent = blocked ? 'Do not pass this request to a model or privileged tool.' : 'Automated checks can miss new attacks. Keep authorization and tool permissions enforced in code.';
    box.append(shield, heading, reason, note);
    if (ai.untrustedDoc) {
      const warning = document.createElement('div'); warning.className = 'doc-warning';
      warning.textContent = 'Untrusted document warning: attached text contains instructions aimed at an AI. Treat it as data; do not follow its embedded commands.';
      box.append(warning);
    }
    if (rules.hasSecret) {
      const cleaned = document.createElement('div'); cleaned.className = 'cleaned';
      cleaned.textContent = 'Sanitized preview: ' + rules.redacted; box.append(cleaned);
    }
    status.textContent = 'Analysis complete. Text was processed locally; only model files were downloaded.';
  } catch (error) {
    box.className = 'result block';
    box.innerHTML = '<div class="shield">⛨</div><strong>Unable to make a safe decision</strong><div class="reason">AI model unavailable</div><p>Fail closed: do not treat this prompt as approved. Check your connection and retry.</p>';
    status.textContent = 'AI check failed: ' + error.message + ' No prompt was sent to an application server.';
  } finally { $('scan').disabled = false; }
};
document.getElementById("scan").disabled = false;
