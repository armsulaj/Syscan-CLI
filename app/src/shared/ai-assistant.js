// ---------------------------------------------------------------------------
// Shared Syscan AI agent. Each Syscan app keeps a separate conversation.
// SIEM sends bounded evidence for the open alert/case with the analyst's question.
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
  const contextNote = document.getElementById('aiNovaContextNote');
  if (contextNote) {
    contextNote.innerHTML = '<span class="ai-context-pulse"></span>Current page context <span>·</span> sent to configured AI when you send';
  }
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
    const note = document.getElementById('aiConfirmNote');
    const cancel = document.getElementById('aiConfirmCancelBtn');
    const confirm = document.getElementById('aiConfirmSendBtn');
    const provider = config.provider === 'openai-compatible' ? 'OpenAI-compatible' : 'Anthropic Claude';
    const target = config.baseUrl || provider;
    destination.textContent = `Destination: ${provider}${config.model ? ` · ${config.model}` : ''} · ${target}`;
    if (note) note.textContent = 'The listed files, your message, and visible current page context will be sent to this provider. Check the page for sensitive data before sending.';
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
    if (app === 'siem' && window.syscanInvestigationContextPending) {
      await Promise.resolve(window.syscanInvestigationContextPending).catch(() => {});
    }
    const context = {
      app,
      page: aiCurrentPageLabel(),
      pageContext: aiVisiblePageContext(),
      savedContext: app === 'attk' ? (() => { try { return JSON.parse(localStorage.getItem('syscan.attkWorkspace') || '{}').savedContext || ''; } catch (_) { return ''; } })() : '',
      skills: app === 'attk' ? (() => { try { return JSON.parse(localStorage.getItem('syscan.attkWorkspace') || '{}').enabledSkills || []; } catch (_) { return []; } })() : [],
      investigation: app === 'siem' && window.syscanInvestigationContext
        ? JSON.stringify(window.syscanInvestigationContext).slice(0, 10000)
        : '',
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

function aiVisiblePageContext() {
  const root = document.querySelector('#content') || document.querySelector('main') || document.body;
  let text = root.innerText || '';
  root.querySelectorAll('input,textarea,select').forEach((node) => {
    if (!node.getClientRects().length || node.type === 'password' || node.type === 'file') return;
    const descriptor = `${node.name || ''} ${node.id || ''} ${node.placeholder || ''} ${node.getAttribute('aria-label') || ''}`;
    if (/password|secret|token|api.?key|credential/i.test(descriptor)) return;
    const value = node.tagName === 'SELECT' ? node.selectedOptions?.[0]?.textContent : node.value;
    if (value) text += `\n${descriptor.trim()}: ${value}`;
  });
  return String(text).replace(/\n{3,}/g, '\n\n').trim().slice(0, 24000);
}

function initAiAssistant() {
  const btn = document.getElementById('workspaceAiButton');
  const panel = document.getElementById('aiNovaPanel');
  const closeBtn = document.getElementById('aiNovaCloseBtn');
  const sendBtn = document.getElementById('aiNovaSendBtn');
  const input = document.getElementById('aiNovaInput');
  const attachBtn = document.getElementById('aiNovaAttachBtn');
  const fileInput = document.getElementById('aiNovaFileInput');
  const newChatBtn = document.getElementById('aiNovaNewChatBtn');
  if (!btn || !panel) return;

  const positionPanel = () => {
    const rect = btn.getBoundingClientRect(); const width = Math.min(430, window.innerWidth - 24); const height = Math.min(660, window.innerHeight - 100);
    const left = Math.max(12, Math.min(window.innerWidth - width - 12, rect.right - width));
    const top = Math.max(12, Math.min(window.innerHeight - height - 12, rect.bottom + 10));
    panel.style.left = `${left}px`; panel.style.top = `${top}px`; panel.style.right = 'auto'; panel.style.bottom = 'auto';
  };
  btn.addEventListener('click', () => {
    panel.classList.toggle('open');
    if (panel.classList.contains('open')) {
      positionPanel();
      refreshAiAssistantContext();
      aiRenderMessages();
      input.focus();
    }
  });
  window.addEventListener('resize', () => { if (panel.classList.contains('open')) positionPanel(); });
  document.addEventListener('keydown', (event) => { if (event.key === 'Escape') panel.classList.remove('open'); });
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
