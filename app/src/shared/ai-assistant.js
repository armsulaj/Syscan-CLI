// ---------------------------------------------------------------------------
// Shared Syscan AI agent. Each Syscan app keeps a separate conversation and
// passes only the active app and page names as context.
// ---------------------------------------------------------------------------
const aiHistories = { cli: [], siem: [], attk: [] };
let aiSending = false;
let aiAttachments = [];

const AI_APP_LABELS = { cli: 'Syscan CLI', siem: 'Syscan SIEM', attk: 'Syscan ATTK' };

function aiCurrentApp() {
  return AI_APP_LABELS[window.currentMode] ? window.currentMode : 'cli';
}

function aiCurrentPageLabel() {
  const active = document.querySelector('#nav .nav-item.active span');
  return active?.textContent?.trim() || (window.currentPage || 'Home');
}

function refreshAiAssistantContext() {
  const app = aiCurrentApp();
  const label = AI_APP_LABELS[app];
  const context = document.getElementById('aiNovaAppContext');
  if (context) context.textContent = `${label} · ${aiCurrentPageLabel()}`;
  const input = document.getElementById('aiNovaInput');
  if (input) input.placeholder = `Ask Syscan AI about ${label}...`;
  aiRenderMessages();
}
window.refreshAiAssistantContext = refreshAiAssistantContext;

function aiRenderMessages() {
  const el = document.getElementById('aiNovaMessages');
  if (!el) return;
  const history = aiHistories[aiCurrentApp()];
  if (!history.length) {
    el.innerHTML = `<div class="ai-nova-empty">Ask about ${AI_APP_LABELS[aiCurrentApp()]}, its current page, or what you are working on. Configure the AI provider under SIEM &rarr; Integrations &rarr; AI Assistant.</div>`;
  } else {
    el.innerHTML = history
      .map(
        (m) => `<div class="ai-nova-msg ${m.role}"><div class="ai-nova-bubble">${mdToHtml(m.content)}</div></div>`
      )
      .join('');
  }
  el.querySelectorAll('[data-ext]').forEach((a) => a.addEventListener('click', () => window.api.openExternal(a.dataset.ext)));
  el.scrollTop = el.scrollHeight;
}

function aiRenderAttachments() {
  const el = document.getElementById('aiNovaAttachments');
  if (!el) return;
  el.innerHTML = aiAttachments.map((file, i) => `<span class="ai-attachment-chip" title="${escapeHtml(file.name)}">📎 ${escapeHtml(file.name)} <button type="button" data-remove-attachment="${i}" aria-label="Remove ${escapeHtml(file.name)}">×</button></span>`).join('');
  el.querySelectorAll('[data-remove-attachment]').forEach((button) => button.addEventListener('click', () => {
    aiAttachments.splice(Number(button.dataset.removeAttachment), 1);
    aiRenderAttachments();
  }));
}

function aiConfirmFiles(config) {
  return new Promise((resolve) => {
    const modal = document.getElementById('aiAttachmentConfirm');
    const list = document.getElementById('aiConfirmFileList');
    const destination = document.getElementById('aiConfirmDestination');
    const cancel = document.getElementById('aiConfirmCancelBtn');
    const confirm = document.getElementById('aiConfirmSendBtn');
    const provider = config.provider === 'openai-compatible' ? 'OpenAI-compatible' : 'Anthropic Claude';
    const target = config.baseUrl || provider;
    destination.textContent = `Destination: ${provider}${config.model ? ` · ${config.model}` : ''} · ${target}`;
    list.innerHTML = aiAttachments.map((f) => `<li>${escapeHtml(f.name)} · ${f.text.length.toLocaleString()} characters</li>`).join('');
    modal.hidden = false;
    const finish = (approved) => {
      modal.hidden = true;
      cancel.removeEventListener('click', onCancel);
      confirm.removeEventListener('click', onConfirm);
      modal.removeEventListener('click', onBackdrop);
      resolve(approved);
    };
    const onCancel = () => finish(false);
    const onConfirm = () => finish(true);
    const onBackdrop = (event) => { if (event.target === modal) finish(false); };
    cancel.addEventListener('click', onCancel);
    confirm.addEventListener('click', onConfirm);
    modal.addEventListener('click', onBackdrop);
  });
}

async function aiSend() {
  if (aiSending) return;
  const app = aiCurrentApp();
  const history = aiHistories[app];
  const input = document.getElementById('aiNovaInput');
  const text = input.value.trim();
  if (!text && !aiAttachments.length) return;
  const attachments = aiAttachments.slice();
  if (attachments.length) {
    let config;
    try { config = await window.api.siem.ai.getConfig(); }
    catch (e) { history.push({ role: 'assistant', content: `Could not read AI provider settings: ${e.message || String(e)}` }); aiRenderMessages(); return; }
    if (!config?.configured) { history.push({ role: 'assistant', content: 'Configure an AI provider under SIEM → Integrations → AI Assistant before sending attachments.' }); aiRenderMessages(); return; }
    if (!(await aiConfirmFiles(config))) return;
  }
  input.value = '';
  input.style.height = 'auto';
  aiAttachments = [];
  aiRenderAttachments();
  const displayText = `${text}${attachments.length ? `${text ? '\n\n' : ''}Attachments: ${attachments.map((f) => f.name).join(', ')}` : ''}` || '(Attached files)';
  history.push({ role: 'user', content: displayText });
  aiRenderMessages();

  aiSending = true;
  const el = document.getElementById('aiNovaMessages');
  el.insertAdjacentHTML('beforeend', `<div class="ai-nova-msg assistant" id="aiNovaPending"><div class="ai-nova-bubble"><span class="spinner"></span>Thinking...</div></div>`);
  el.scrollTop = el.scrollHeight;

  try {
    const context = {
      app,
      page: aiCurrentPageLabel(),
    };
    const outboundHistory = history.map((m) => ({ ...m }));
    if (attachments.length) {
      const filesText = attachments.map((f) => `--- ${f.name} ---\n${f.text}`).join('\n\n');
      outboundHistory[outboundHistory.length - 1].content = `${text || 'Please review the attached files.'}\n\n${filesText}`;
    }
    const reply = await window.api.siem.ai.chat(outboundHistory, context);
    history.push({ role: 'assistant', content: reply || '(empty response)' });
  } catch (e) {
    history.push({ role: 'assistant', content: `Error: ${e.message || String(e)}` });
  } finally {
    aiSending = false;
    aiRenderMessages();
  }
}

function initAiAssistant() {
  const btn = document.getElementById('aiNovaBtn');
  const panel = document.getElementById('aiNovaPanel');
  const closeBtn = document.getElementById('aiNovaCloseBtn');
  const sendBtn = document.getElementById('aiNovaSendBtn');
  const input = document.getElementById('aiNovaInput');
  const attachBtn = document.getElementById('aiNovaAttachBtn');
  const fileInput = document.getElementById('aiNovaFileInput');
  const newChatBtn = document.getElementById('aiNovaNewChatBtn');
  if (!btn || !panel) return;

  btn.addEventListener('click', () => {
    panel.classList.toggle('open');
    if (panel.classList.contains('open')) {
      refreshAiAssistantContext();
      aiRenderMessages();
      input.focus();
    }
  });
  closeBtn.addEventListener('click', () => panel.classList.remove('open'));
  attachBtn.addEventListener('click', () => fileInput.click());
  fileInput.addEventListener('change', async () => {
    const selected = Array.from(fileInput.files || []);
    fileInput.value = '';
    if (aiAttachments.length + selected.length > 5) { alert('Attach up to 5 text files per message.'); return; }
    const accepted = [];
    let total = aiAttachments.reduce((sum, f) => sum + f.size, 0);
    for (const file of selected) {
      if (file.size > 1024 * 1024 || total + file.size > 2 * 1024 * 1024) { alert(`${file.name} exceeds the 1 MB per-file or 2 MB total limit.`); continue; }
      try { const text = await file.text(); if (text.includes('\u0000')) { alert(`${file.name} does not look like a text file.`); continue; } accepted.push({ name: file.name, size: file.size, text }); total += file.size; }
      catch { alert(`Could not read ${file.name}.`); }
    }
    aiAttachments.push(...accepted);
    aiRenderAttachments();
  });
  newChatBtn.addEventListener('click', () => {
    if (aiSending) return;
    aiHistories[aiCurrentApp()] = [];
    aiAttachments = [];
    aiRenderAttachments();
    aiRenderMessages();
    input.focus();
  });
  sendBtn.addEventListener('click', aiSend);
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      aiSend();
    }
  });
  input.addEventListener('input', () => {
    input.style.height = 'auto';
    input.style.height = Math.min(input.scrollHeight, 120) + 'px';
  });
}
