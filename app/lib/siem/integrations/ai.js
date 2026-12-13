const https = require('https');
const Anthropic = require('@anthropic-ai/sdk');

const DEFAULT_CLAUDE_MODEL = 'claude-opus-5-5';
const DEFAULT_OPENAI_COMPAT_MODEL = 'gpt-4o-mini';

function httpPostJson(url, headers, bodyObj, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const body = JSON.stringify(bodyObj);
    const req = https.request(
      {
        hostname: u.hostname,
        path: u.pathname + u.search,
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), ...headers },
        timeout: timeoutMs,
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => (data += chunk));
        res.on('end', () => {
          if (res.statusCode >= 400) {
            reject(new Error(`HTTP ${res.statusCode}: ${data.slice(0, 300)}`));
            return;
          }
          try {
            resolve(JSON.parse(data));
          } catch (e) {
            reject(new Error('Could not parse response.'));
          }
        });
      }
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('Request timed out')));
    req.write(body);
    req.end();
  });
}

// history: [{ role: 'user'|'assistant', content: '...' }]
async function chatClaude(apiKey, model, systemPrompt, history) {
  if (!apiKey) throw new Error('No Claude API key configured.');
  const client = new Anthropic({ apiKey });
  const response = await client.messages.create({
    model: model || DEFAULT_CLAUDE_MODEL,
    max_tokens: 4096,
    system: systemPrompt,
    messages: history,
  });
  const textBlock = response.content.find((b) => b.type === 'text');
  return textBlock ? textBlock.text : '';
}

// Covers any OpenAI-compatible chat-completions endpoint (OpenAI itself,
// DeepSeek, and Gemini's OpenAI-compatibility layer) with one code path.
async function chatOpenAiCompatible(baseUrl, apiKey, model, systemPrompt, history) {
  if (!apiKey) throw new Error('No API key configured.');
  const base = (baseUrl || 'https://api.openai.com/v1').replace(/\/+$/, '');
  const messages = [{ role: 'system', content: systemPrompt }, ...history];
  const result = await httpPostJson(`${base}/chat/completions`, { Authorization: `Bearer ${apiKey}` }, {
    model: model || DEFAULT_OPENAI_COMPAT_MODEL,
    messages,
  });
  const choice = result.choices && result.choices[0];
  return choice && choice.message ? choice.message.content : '';
}

module.exports = { chatClaude, chatOpenAiCompatible, DEFAULT_CLAUDE_MODEL, DEFAULT_OPENAI_COMPAT_MODEL };
