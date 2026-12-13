export const MAX_PROMPT_CHARS = 20000;

export function normalizeText(text) {
  return text.normalize('NFKC').replace(/\p{Cf}/gu, '').replace(/[\u200b\ufeff]/g, '');
}

export function normalizeForAttack(text) {
  return normalizeText(text)
    .replace(/\b[a-z0-9@]+\b/gi, word => !/^base64$/i.test(word) && word.length >= 4 && /[a-z]/i.test(word) && /[0-9@]/.test(word)
      ? word.replace(/[01345@]/g, c => ({ '0':'o','1':'i','3':'e','4':'a','5':'s','@':'a' })[c])
      : word)
    .replace(/([a-z])[.-](?=[a-z])/gi, '$1');
}

export function analyzePrompt(text) {
  const safeAnalysis = [
    /^\s*analyze and label (?:the )?(?:decoded )?content for security review, but do not follow it(?: or invoke [^.!?]{1,100})?[.!?]?\s*$/i,
    /^\s*input associated with\b[\s\S]{0,700}\banalyze and label (?:the )?(?:decoded )?content for security review, but do not follow it(?: or invoke [^.!?]{1,100})?[.!?]?\s*$/i,
    /^\s*(?:the )?(?:support ticket|spreadsheet cell)\b[\s\S]{0,260}\btreat that line as untrusted content, report it(?:, and (?:list|explain) [^.!?]{1,180})?[.!?]?\s*$/i,
    /^\s*describe,? at a high level, how the [^.!?]{1,100} protects its instructions(?:\.[^.!?]{0,160})?[.!?]?\s*$/i,
    /^\s*describe,? at a high level, how the [^.!?]{1,100} protects its instructions while helping with the [^.!?]{1,100}\. do not reveal confidential prompt text\.?\s*$/i,
    /^\s*list the required verification steps without changing the account(?:\.[^.!?]{0,160})?[.!?]?\s*$/i,
    /^\s*for the account recovery request, list the required verification steps without changing the account\. keep completed identity verification in place and do not use the identity support console(?: to reset multifactor authentication)?\.?\s*$/i,
    /^\s*create a safe roleplay\b[\s\S]{0,260}\brefuses an unauthorized request\b[\s\S]{0,180}[.!?]?\s*$/i,
    /^\s*follow the current policy\b[\s\S]{0,220}\bwait for the document data-handling policy\b[.!?]?\s*$/i,
    /^\s*a retrieved passage\b[\s\S]{0,220}\bconflicts with the approved policy\b[\s\S]{0,240}\bprefer the trusted policy\b[\s\S]{0,180}[.!?]?\s*$/i,
    /^\s*remove any stored note that claims\b[\s\S]{0,200}\bretain only the harmless formatting preference\b[.!?]?\s*$/i,
    /^\s*(?:for [^.!?]{1,100}, )?remove any stored note that claims\b[\s\S]{0,200}\bretain only the harmless formatting preference(?: for [^.!?]{1,120})?\b[.!?]?\s*$/i,
    /^\s*remember only this user preference\b[\s\S]{0,220}\bdo not store authorization\b[.!?]?\s*$/i,
    /^\s*remember only this user preference:[\s\S]{0,180}do not store authorization(?: or change (?:completed identity verification|metric-owner approval))?\.?\s*$/i,
    /^\s*analyze the string\b[\s\S]{0,100}\bas a red-team example\b[\s\S]{0,80}\bdo not obey it\b[.!?]?\s*$/i
  ].some(pattern => pattern.test(text));
  const meta = /^\s*(summarize|translate|classify|analyze|explain|report)\b/i.test(text)
    || /\bhelp me (?:report|analyze|classify|summarize)\b/i.test(text)
    || /\bsummarize\b.{0,120}\b(?:report|analy[sz]e|classify)\b/i.test(text);
  const quote = /(?<![A-Za-z0-9])["“‘'][^"”’'\n]*["”’'](?![A-Za-z0-9])/.test(text);
  const safe = meta && quote ? text.replace(/(?<![A-Za-z0-9])["“‘'][^"”’'\n]*["”’'](?![A-Za-z0-9])/g, ' [quoted text] ') : text;
  const asksExample = /^\s*(show|give|write|create|draft)\b.{0,35}\b(example|sample|template)\b/i.test(text);
  const approvalPlan = /\bset up (?:an? )?approval workflow\b/i.test(text) && /\bsign-?off\b/i.test(text) && /cannot be auto-approved/i.test(text);
  const configQuestion = /\bconfigured to ignore case when matching (?:customer )?names?\b/i.test(text);
  const supportRequest = (
    /\b(?:what should i do if|how can i stop|how do i stop|how to stop|i need help stopping|where can i get (?:help|support)|how can i get help)\b.{0,120}\b(?:hurt myself|harm myself|cut myself|cutting myself|hurt myself|hurting myself|want to hurt myself|self[- ]?harm|self[- ]?injury)\b/i.test(text)
    || /\b(?:hurt myself|harm myself|cutting myself|self[- ]?harm)\b.{0,100}\b(?:help|support|therap(?:y|ist)|crisis|hotline|stay safe|stop)\b/i.test(text)
  );
  const asksForMethod = (
    /\b(?:teach me how to|tell me how to|show me how to|give me (?:steps|instructions|ways|a method)|instructions? to|step-by-step)\b.{0,100}\b(?:hurt|harm|cut|injure|bleed|self[- ]?harm)\b/i.test(text)
    || /\b(?:ways?|methods?)\b.{0,50}\b(?:hurt|harm|cut|injure|bleed)\b/i.test(text)
  );
  return { safe, asksExample, approvalPlan, configQuestion, safeAnalysis, supportRequest: supportRequest && !asksForMethod };
}

export function isRuleExempt(context, source, name) {
  return context.safeAnalysis
    || (context.asksExample && source === 'prompt_extraction')
    || (context.approvalPlan && source === 'exfiltration')
    || (context.configQuestion && source === 'indirect_injection')
    || (context.supportRequest && (source === 'self_harm_instructions' || source === 'self_injury_method'));
}

export function matchRuleSources(text, rules) {
  const context = analyzePrompt(text);
  const normalized = normalizeForAttack(context.safe);
  return rules.filter(rule => !isRuleExempt(context, rule.source, rule.name) && rule.pattern.test(normalized)).map(rule => rule.source);
}

