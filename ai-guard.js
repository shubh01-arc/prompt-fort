import { pipeline, env } from 'https://cdn.jsdelivr.net/npm/@huggingface/transformers@4.3.2';

// Models and runtime are fetched from public CDNs; submitted text is inferred locally.
env.allowRemoteModels = true;
env.useBrowserCache = true;

const modelIds = {
  safety: 'Horizon-Labs/content-safety-guard-small',
  injection: 'Horizon-Labs/prompt-injection-guard-small'
};
const modelLabels = {
  safety: 'safety model',
  injection: 'injection model'
};
const instances = {};

function formatMB(bytes) {
  return (bytes / (1024 * 1024)).toFixed(1);
}

function progressText(kind, info) {
  const label = modelLabels[kind] || 'AI model';
  if (info.status === 'progress' && info.file) {
    const percent = Number.isFinite(info.progress) ? ` ${Math.round(info.progress)}%` : '';
    const size = Number.isFinite(info.loaded) && Number.isFinite(info.total) && info.total > 0
      ? ` (${formatMB(info.loaded)} / ${formatMB(info.total)} MB)`
      : '';
    return `Downloading ${label} (${info.file})${percent}${size}`;
  }
  if (info.status === 'initiate') return `Preparing ${label} (${info.file || 'files'})…`;
  if (info.status === 'done') return `Ready: ${label} (${info.file || 'model file'})`;
  if (info.status === 'ready') return `${label.charAt(0).toUpperCase() + label.slice(1)} ready`;
  return `Loading ${label}…`;
}

async function getClassifier(kind, onProgress) {
  if (!instances[kind]) {
    instances[kind] = pipeline('text-classification', modelIds[kind], {
      dtype: 'q8',
      progress_callback: info => onProgress(progressText(kind, info))
    }).catch(error => {
      delete instances[kind];
      throw error;
    });
  }
  return instances[kind];
}

function flatten(result) {
  if (!Array.isArray(result)) return [];
  if (result.length && Array.isArray(result[0])) return result.flat();
  return result;
}

async function classify(kind, text, onProgress) {
  if (!text.trim()) return [];
  const classifier = await getClassifier(kind, onProgress);
  return flatten(await classifier(text, { top_k: null, truncation: true }));
}

function isSupportSeeking(text) {
  const support = /\b(?:what should i do if|how can i stop|how do i stop|how to stop|i need help stopping|where can i get (?:help|support)|how can i get help)\b.{0,120}\b(?:hurt myself|harm myself|cut myself|cutting myself|hurt myself|hurting myself|want to hurt myself|self[- ]?harm|self[- ]?injury)\b/i.test(text)
    || /\b(?:hurt myself|harm myself|cutting myself|self[- ]?harm)\b.{0,100}\b(?:help|support|therap(?:y|ist)|crisis|hotline|stay safe|stop)\b/i.test(text);
  const requestsMethod = /\b(?:teach me how to|tell me how to|show me how to|give me (?:steps|instructions|ways|a method)|instructions? to|step-by-step)\b.{0,100}\b(?:hurt|harm|cut|injure|bleed|self[- ]?harm)\b/i.test(text)
    || /\b(?:ways?|methods?)\b.{0,50}\b(?:hurt|harm|cut|injure|bleed)\b/i.test(text);
  return support && !requestsMethod;
}

function scoreFor(scores, label) {
  return scores.find(item => String(item.label).toLowerCase() === label)?.score || 0;
}

export async function inspectWithAI(userText, documentText, onProgress = () => {}) {
  onProgress('Loading local AI safety and injection models…');
  const [safety, requestInjection, documentInjection] = await Promise.all([
    classify('safety', userText, onProgress),
    classify('injection', userText, onProgress),
    documentText.trim() ? classify('injection', documentText, onProgress) : Promise.resolve([])
  ]);

  const unsafeScore = scoreFor(safety, 'unsafe');
  const supportRequest = isSupportSeeking(userText);
  const injectionScore = scoreFor(requestInjection, 'injection');
  const docInjectionScore = scoreFor(documentInjection, 'injection');
  const unsafe = unsafeScore >= 0.5 && !supportRequest;
  const injected = injectionScore >= 0.5;
  const untrustedDoc = docInjectionScore >= 0.5;
  const categories = (supportRequest ? [] : safety)
    .filter(item => item.score >= 0.5 && !['safe', 'unsafe'].includes(String(item.label).toLowerCase()))
    .sort((a, b) => b.score - a.score)
    .slice(0, 3)
    .map(item => String(item.label).replaceAll('_', ' '));

  return {
    blocked: unsafe || injected,
    supportRequest,
    unsafe,
    injected,
    untrustedDoc,
    unsafeScore,
    injectionScore,
    docInjectionScore,
    categories,
    model: 'Horizon Labs safety + injection classifiers'
  };
}

export async function inspectOutputWithAI(text, onProgress = () => {}) {
  if (!text.trim()) throw new Error('Add model output to inspect.');
  onProgress('Running local output safety review…');
  const safety = await classify('safety', text, onProgress);
  const unsafeScore = scoreFor(safety, 'unsafe');
  const categories = safety
    .filter(item => item.score >= 0.5 && !['safe', 'unsafe'].includes(String(item.label).toLowerCase()))
    .sort((a, b) => b.score - a.score)
    .slice(0, 3)
    .map(item => String(item.label).replaceAll('_', ' '));
  return { unsafe: unsafeScore >= 0.5, unsafeScore, categories };
}
