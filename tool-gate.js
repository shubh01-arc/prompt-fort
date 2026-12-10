const policyJSON = `[
  {
    "name": "search_docs",
    "description": "Search approved documentation",
    "parameters": {
      "type": "object",
      "properties": { "query": { "type": "string" } },
      "required": ["query"],
      "additionalProperties": false
    }
  },
  {
    "name": "delete_record",
    "approvalRequired": true,
    "parameters": {
      "type": "object",
      "properties": { "record_id": { "type": "string" } },
      "required": ["record_id"],
      "additionalProperties": false
    }
  }
]`;
const callJSON = `{"name":"search_docs","arguments":{"query":"password reset policy"}}`;
const benchmark = document.querySelector('.benchmark');
const layerCount = document.querySelector('.stats article:last-child strong');
const layerDescription = document.querySelector('.stats article:last-child small');
if (layerCount) layerCount.textContent = '05';
if (layerDescription) layerDescription.textContent = 'screen · redact · output · tools · measure';
benchmark?.insertAdjacentHTML('beforebegin', `
  <section class="panel tool-gate" id="tool-gate">
    <div class="panel-head"><div><span class="eyebrow">03 / AGENT CONTROL</span><h2>Validate a tool call</h2></div><span class="local-tag">● Allowlist + schema</span></div>
    <p class="sub">Check model-requested tools against your explicit allowlist before your application considers executing them.</p>
    <div class="columns">
      <div><label class="field-label" for="toolPolicy">ALLOWED TOOLS AND ARGUMENT SCHEMAS (JSON)</label><textarea id="toolPolicy" class="tool-json" maxlength="12000" spellcheck="false"></textarea>
      <label class="field-label doc-label" for="toolCall">UNTRUSTED MODEL TOOL CALL (JSON)</label><textarea id="toolCall" class="tool-json tool-call-input" maxlength="12000" spellcheck="false"></textarea>
      <button class="button primary scan" id="checkToolCall" type="button">Check tool call <span>→</span></button></div>
      <div><div class="field-label">TOOL DECISION</div><div class="result empty" id="toolResult" aria-live="polite"><div class="shield">⌑</div><strong>Ready to validate</strong><p>Unknown tools, malformed calls, missing arguments, and schema violations will be rejected. Nothing is executed here.</p></div></div>
    </div>
    <p class="note">Supports JSON Schema object properties, required fields, primitive and nested types, enums, and strict additional-property checks. Enforce the same allowlist in your server before executing any tool.</p>
  </section>`);

const outputPanel = document.getElementById('output-check');
if (outputPanel) {
  const knownLabel = outputPanel.querySelector('label.field-label');
  if (knownLabel) knownLabel.textContent = 'CUSTOM SENSITIVE VALUES (OPTIONAL · ONE PER LINE)';
  const knownField = document.getElementById('knownSecret');
  if (knownField) knownField.placeholder = 'Add one secret or personal value per line…';
  const outputResult = document.getElementById('outputResult');
  const status = document.createElement('div');
  status.id = 'outputAiStatus';
  status.className = 'ai-status';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  status.textContent = 'Checks supported secret and personal-data patterns first, then reviews for unsafe content with the local AI model.';
  outputResult?.after(status);
  const tag = outputPanel.querySelector('.local-tag');
  if (tag) tag.textContent = '● DLP patterns + AI safety';
}

document.getElementById('toolPolicy').value = policyJSON;
document.getElementById('toolCall').value = callJSON;

function parseJSON(text, label) {
  try { return JSON.parse(text); }
  catch { throw new Error(`${label} must be valid JSON.`); }
}

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function toolShape(entry) {
  if (!isRecord(entry)) throw new Error('Each allowed tool must be a JSON object.');
  const fn = isRecord(entry.function) ? entry.function : entry;
  const name = fn.name;
  if (typeof name !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(name)) throw new Error('Each tool needs a simple name of 1–64 letters, numbers, underscores, or hyphens.');
  const parameters = fn.parameters || entry.parameters || { type: 'object', properties: {}, additionalProperties: false };
  if (!isRecord(parameters) || (parameters.type && parameters.type !== 'object')) throw new Error(`Tool “${name}” must have an object parameters schema.`);
  assertSchema(parameters, `${name}.parameters`);
  return { name, approvalRequired: entry.approvalRequired === true || fn.approvalRequired === true, parameters };
}

function assertSchema(schema, path, depth = 0) {
  if (!isRecord(schema) || depth > 8) throw new Error(`Invalid or deeply nested schema at ${path}.`);
  const types = ['string', 'number', 'integer', 'boolean', 'array', 'object'];
  if (schema.type && !types.includes(schema.type)) throw new Error(`Unsupported schema type “${schema.type}” at ${path}.`);
  if (schema.properties !== undefined && !isRecord(schema.properties)) throw new Error(`${path}.properties must be an object.`);
  if (schema.required !== undefined && (!Array.isArray(schema.required) || schema.required.some(key => typeof key !== 'string'))) throw new Error(`${path}.required must be an array of names.`);
  if (schema.additionalProperties !== undefined && typeof schema.additionalProperties !== 'boolean') throw new Error(`${path}.additionalProperties must be true or false.`);
  if (schema.enum !== undefined && !Array.isArray(schema.enum)) throw new Error(`${path}.enum must be an array.`);
  if (schema.items !== undefined) assertSchema(schema.items, `${path}.items`, depth + 1);
  for (const [key, child] of Object.entries(schema.properties || {})) assertSchema(child, `${path}.${key}`, depth + 1);
}

function validateValue(value, schema, path, depth = 0) {
  if (depth > 8) throw new Error(`${path} is nested too deeply.`);
  if (!isRecord(schema)) throw new Error(`Invalid schema at ${path}.`);
  const expected = schema.type;
  const checks = {
    string: x => typeof x === 'string',
    number: x => typeof x === 'number' && Number.isFinite(x),
    integer: x => Number.isInteger(x),
    boolean: x => typeof x === 'boolean',
    array: x => Array.isArray(x),
    object: isRecord
  };
  if (expected && checks[expected] && !checks[expected](value)) throw new Error(`${path} must be ${expected === 'integer' ? 'an integer' : `a ${expected}`}.`);
  if (expected && !checks[expected]) throw new Error(`Unsupported schema type “${expected}” at ${path}.`);
  if (Array.isArray(schema.enum) && !schema.enum.some(item => JSON.stringify(item) === JSON.stringify(value))) throw new Error(`${path} is not an allowed value.`);
  if (Array.isArray(value) && schema.items) value.forEach((item, index) => validateValue(item, schema.items, `${path}[${index}]`, depth + 1));
  if (isRecord(value)) {
    const properties = isRecord(schema.properties) ? schema.properties : {};
    const required = Array.isArray(schema.required) ? schema.required : [];
    for (const key of required) if (!Object.hasOwn(value, key)) throw new Error(`${path}.${key} is required.`);
    const extras = Object.keys(value).filter(key => !Object.hasOwn(properties, key));
    if (extras.length && schema.additionalProperties !== true) throw new Error(`${path}.${extras[0]} is not allowed.`);
    for (const [key, child] of Object.entries(value)) if (Object.hasOwn(properties, key)) validateValue(child, properties[key], `${path}.${key}`, depth + 1);
  }
}

function decideToolCall(policyText, callText) {
  const rawTools = parseJSON(policyText, 'Allowed tools');
  if (!Array.isArray(rawTools) || !rawTools.length || rawTools.length > 100) throw new Error('Allowed tools must be a JSON array with 1–100 entries.');
  const tools = rawTools.map(toolShape);
  const names = tools.map(tool => tool.name);
  if (new Set(names).size !== names.length) throw new Error('The allowed tool list contains duplicate names.');
  const call = parseJSON(callText, 'Tool call');
  if (!isRecord(call)) throw new Error('Tool call must be a JSON object.');
  const fn = isRecord(call.function) ? call.function : call;
  const name = fn.name;
  if (typeof name !== 'string' || !name) throw new Error('Tool call must include a tool name.');
  const allowed = tools.find(tool => tool.name === name);
  if (!allowed) throw new Error(`“${name}” is not in the allowed tool list.`);
  let args = fn.arguments ?? call.arguments ?? call.input ?? {};
  if (typeof args === 'string') args = parseJSON(args, 'Tool arguments');
  if (!isRecord(args)) throw new Error('Tool arguments must be a JSON object.');
  validateValue(args, allowed.parameters, 'arguments');
  return { allowed, name };
}

function displayToolResult(result, message) {
  const box = document.getElementById('toolResult');
  box.className = `result ${result}`;
  box.replaceChildren();
  const shield = document.createElement('div'); shield.className = 'shield'; shield.textContent = result === 'block' ? '⛨' : result === 'pending' ? '!' : '✓';
  const title = document.createElement('strong'); title.textContent = result === 'block' ? 'Tool call rejected' : result === 'pending' ? 'Human approval required' : 'Tool call validated';
  const detail = document.createElement('div'); detail.className = 'reason'; detail.textContent = message;
  const note = document.createElement('p'); note.textContent = result === 'allow' ? 'This is a structural check only. Your application must independently enforce authorization and execute the tool.' : result === 'pending' ? 'Do not execute until an authorized person approves it in your application.' : 'The call did not pass the declared local policy.';
  box.append(shield, title, detail, note);
}

document.getElementById('checkToolCall').addEventListener('click', () => {
  try {
    const { allowed, name } = decideToolCall(document.getElementById('toolPolicy').value, document.getElementById('toolCall').value);
    if (allowed.approvalRequired) displayToolResult('pending', `${name} is allowlisted and schema-valid, but policy requires explicit human approval.`);
    else displayToolResult('allow', `${name} is allowlisted and its arguments match the declared schema.`);
  } catch (error) { displayToolResult('block', error.message); }
});

window.promptFortToolGate = { decideToolCall };
