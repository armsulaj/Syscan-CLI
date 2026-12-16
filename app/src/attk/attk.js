// Syscan ATTK is an AI assisted security planning workspace. It never runs tests.
const ATTK_NAV = [
  { key: 'attk-ai', label: 'AI API Integration', icon: 'connections', group: 'ATTK' },
  { key: 'attk-skills', label: 'Skills', icon: 'tools', group: 'ATTK' },
  { key: 'attk-reports', label: 'Reports', icon: 'reports', group: 'ATTK' },
  { key: 'attk-context', label: 'Saved AI Context', icon: 'logs', group: 'ATTK' },
];

const ATTK_SKILLS = [
  { id: 'authorized-scope', title: 'Authorized scope review', description: 'Clarify ownership, approved assets, exclusions, time windows, and stop conditions before proposing assessment work.' },
  { id: 'threat-modeling', title: 'Threat modeling', description: 'Map assets, trust boundaries, likely threats, and defensive assumptions from the information provided.' },
  { id: 'web-security', title: 'Web application review', description: 'Review supplied web architecture or code for common security risks and explain evidence and confidence.' },
  { id: 'cloud-review', title: 'Cloud configuration review', description: 'Assess supplied cloud configuration and identity details, emphasizing least privilege and public exposure.' },
  { id: 'vulnerability-triage', title: 'Vulnerability triage', description: 'Explain supplied CVEs or findings, assess applicability from supplied evidence, and prioritize remediation.' },
  { id: 'report-writing', title: 'Assessment report writing', description: 'Turn reviewed evidence into a clear summary, impact, limitations, and practical defensive recommendations.' },
  { id: 'remediation', title: 'Remediation planning', description: 'Draft minimal, reviewable fixes and verification steps; never apply changes or execute commands.' },
  { id: 'purple-team', title: 'Detection validation planning', description: 'Plan benign, authorized tabletop checks and identify the expected defensive telemetry and response.' },
];

function readAttkState() {
  try {
    const state = JSON.parse(localStorage.getItem('syscan.attkWorkspace') || '{}');
    return {
      savedContext: typeof state.savedContext === 'string' ? state.savedContext : '',
      enabledSkills: Array.isArray(state.enabledSkills) ? state.enabledSkills : ATTK_SKILLS.map((skill) => skill.id),
      reports: Array.isArray(state.reports) ? state.reports : [],
    };
  } catch (_) { return { savedContext: '', enabledSkills: ATTK_SKILLS.map((skill) => skill.id), reports: [] }; }
}
function writeAttkState(state) { localStorage.setItem('syscan.attkWorkspace', JSON.stringify(state)); }
function attkEscape(value) { return escapeHtml(String(value ?? '')); }
function attkPageHeading(title, subtitle) { return `<div class="attk-kicker">SYSCAN ATTK <span>·</span> AI SECURITY WORKSPACE</div><h1 class="page-title">${attkEscape(title)}</h1><div class="page-sub">${attkEscape(subtitle)}</div>`; }

async function renderAttkPage(page) {
  const content = document.getElementById('content');
  const current = page || 'attk-ai';
  if (current === 'attk-ai') {
    content.innerHTML = `${attkPageHeading('AI API integration', 'Connect the AI provider used by Syscan AI across the three apps. Your key is stored in the local OS credential vault.')}
      <div class="panel attk-form attk-integration-card"><div class="panel-header"><div><div class="panel-title"><span id="attkAiLogo">${brandLogoHtml('Anthropic Claude', 'attk-provider-logo')}</span>AI provider</div><div class="page-sub">Choose a provider and model. Re-enter the API key when saving changes.</div></div><span id="attkAiState" class="badge badge-neutral">Loading…</span></div>
      <label class="field-label">Provider<select class="field-select" id="attkAiProvider"><option value="claude">Claude (Anthropic)</option><option value="openai-compatible">OpenAI-compatible API</option></select></label>
      <label class="field-label">Model<input class="field-input" id="attkAiModel" placeholder="Provider model name" /></label>
      <label class="field-label" id="attkAiBaseUrlField" hidden>API base URL<input class="field-input" id="attkAiBaseUrl" placeholder="https://api.openai.com/v1" /></label>
      <label class="field-label">API key<input class="field-input" id="attkAiKey" type="password" autocomplete="new-password" placeholder="Enter API key to save or replace it" /></label>
      <div class="toolbar"><button class="btn primary" id="attkAiSave">Save AI integration</button><span id="attkAiStatus" class="status-msg" role="status"></span></div></div>`;
    const provider = document.getElementById('attkAiProvider');
    const status = document.getElementById('attkAiStatus');
    const keyInput = document.getElementById('attkAiKey');
    const baseField = document.getElementById('attkAiBaseUrlField');
    try {
      const config = await window.api.siem.ai.getConfig();
      if (!document.getElementById('attkAiProvider')) return;
      provider.value = config.provider || 'claude';
      document.getElementById('attkAiModel').value = config.model || '';
      document.getElementById('attkAiBaseUrl').value = config.baseUrl || '';
      baseField.hidden = provider.value !== 'openai-compatible';
      const updateProviderLogo = () => {
        const baseUrl = document.getElementById('attkAiBaseUrl').value;
        let brand = provider.value === 'claude' ? 'Anthropic Claude' : 'OpenAI-compatible API';
        if (provider.value === 'openai-compatible' && /openai\.com/i.test(baseUrl)) brand = 'OpenAI';
        else if (provider.value === 'openai-compatible' && /deepseek/i.test(baseUrl)) brand = 'DeepSeek';
        else if (provider.value === 'openai-compatible' && /googleapis\.com|generativelanguage/i.test(baseUrl)) brand = 'Google Cloud';
        document.getElementById('attkAiLogo').innerHTML = brandLogoHtml(brand, 'attk-provider-logo');
        wireBrandLogos(document.getElementById('attkAiLogo'));
      };
      updateProviderLogo();
      const state = document.getElementById('attkAiState');
      state.textContent = config.configured ? 'Connected' : 'Setup needed';
      state.className = `badge ${config.configured ? 'badge-ok' : 'badge-warn'}`;
    } catch (error) {
      status.textContent = `Could not load AI settings: ${error.message || error}`;
    }
    provider.addEventListener('change', () => { baseField.hidden = provider.value !== 'openai-compatible'; document.getElementById('attkAiBaseUrl').dispatchEvent(new Event('input')); });
    document.getElementById('attkAiBaseUrl').addEventListener('input', () => {
      const baseUrl = document.getElementById('attkAiBaseUrl').value;
      const brand = /openai\.com/i.test(baseUrl) ? 'OpenAI' : /deepseek/i.test(baseUrl) ? 'DeepSeek' : /googleapis\.com|generativelanguage/i.test(baseUrl) ? 'Google Cloud' : 'OpenAI-compatible API';
      document.getElementById('attkAiLogo').innerHTML = brandLogoHtml(provider.value === 'claude' ? 'Anthropic Claude' : brand, 'attk-provider-logo');
      wireBrandLogos(document.getElementById('attkAiLogo'));
    });
    document.getElementById('attkAiSave').addEventListener('click', async () => {
      const apiKey = keyInput.value.trim();
      if (!apiKey) { status.textContent = 'Enter the API key to save the integration.'; keyInput.focus(); return; }
      const saveButton = document.getElementById('attkAiSave');
      saveButton.disabled = true; status.textContent = 'Saving securely…';
      try {
        await window.api.siem.ai.saveConfig({ provider: provider.value, model: document.getElementById('attkAiModel').value.trim(), baseUrl: document.getElementById('attkAiBaseUrl').value.trim(), apiKey });
        keyInput.value = ''; status.textContent = 'AI provider saved in the local credential vault.';
        const state = document.getElementById('attkAiState'); state.textContent = 'Connected'; state.className = 'badge badge-ok';
      } catch (error) { status.textContent = `Could not save provider: ${error.message || error}`; }
      finally { saveButton.disabled = false; }
    });
  } else if (current === 'attk-skills') {
    const state = readAttkState();
    content.innerHTML = `${attkPageHeading('Skills', 'Choose the guidance Syscan AI can use when helping with ATTK work. Selected skills are sent as context with your ATTK questions.')}
      <div class="attk-skills-toolbar"><span class="status-msg">${state.enabledSkills.length} of ${ATTK_SKILLS.length} skills enabled</span><button class="btn sm" id="attkSkillsAll">Enable all</button><button class="btn sm" id="attkSkillsNone">Clear all</button></div>
      <div class="attk-skill-list">${ATTK_SKILLS.map((skill) => `<label class="panel attk-skill"><input type="checkbox" data-attk-skill="${skill.id}" ${state.enabledSkills.includes(skill.id) ? 'checked' : ''}><span><strong>${attkEscape(skill.title)}</strong><small>${attkEscape(skill.description)}</small></span></label>`).join('')}</div><div class="status-msg" id="attkSkillsStatus" role="status">Changes save as you edit.</div>`;
    const persist = () => {
      const next = readAttkState();
      next.enabledSkills = [...content.querySelectorAll('[data-attk-skill]:checked')].map((input) => input.dataset.attkSkill);
      writeAttkState(next);
      document.querySelector('.attk-skills-toolbar .status-msg').textContent = `${next.enabledSkills.length} of ${ATTK_SKILLS.length} skills enabled`;
      document.getElementById('attkSkillsStatus').textContent = 'Saved on this device. These skills are included in ATTK AI requests.';
    };
    content.querySelectorAll('[data-attk-skill]').forEach((input) => input.addEventListener('change', persist));
    document.getElementById('attkSkillsAll').addEventListener('click', () => { content.querySelectorAll('[data-attk-skill]').forEach((input) => { input.checked = true; }); persist(); });
    document.getElementById('attkSkillsNone').addEventListener('click', () => { content.querySelectorAll('[data-attk-skill]').forEach((input) => { input.checked = false; }); persist(); });
  } else if (current === 'attk-context') {
    const state = readAttkState();
    content.innerHTML = `${attkPageHeading('Saved AI context', 'This is the persistent ATTK context added to AI requests. Edit it here and changes are saved immediately on this device.')}
      <div class="panel attk-form"><div class="panel-header"><div><div class="panel-title">Context sent with ATTK questions</div><div class="page-sub">Use stable details such as your environment, goals, terminology, and reporting preferences. Avoid secrets.</div></div><span class="badge badge-neutral">Local · editable</span></div>
      <textarea class="field-textarea attk-context-editor" id="attkSavedContext" rows="18" maxlength="12000" placeholder="No saved context yet. Add non-sensitive background or preferences for ATTK here…">${attkEscape(state.savedContext)}</textarea><div class="attk-context-footer"><span class="status-msg" id="attkContextStatus" role="status">Saved locally · included in ATTK AI requests</span><span class="status-msg"><span id="attkContextCount">${state.savedContext.length}</span> / 12,000</span></div></div>`;
    const editor = document.getElementById('attkSavedContext');
    editor.addEventListener('input', () => {
      const next = readAttkState(); next.savedContext = editor.value; writeAttkState(next);
      document.getElementById('attkContextCount').textContent = String(editor.value.length);
      document.getElementById('attkContextStatus').textContent = 'Saved just now · included in the next ATTK AI request';
    });
  } else if (current === 'attk-reports') {
    const state = readAttkState();
    content.innerHTML = `${attkPageHeading('Reports', 'Review or export your ATTK AI setup, selected skills, and saved context as a local report.')}
      <div class="stat-grid"><div class="stat-card"><div class="label">AI provider</div><div class="value" id="attkReportProvider">Loading…</div></div><div class="stat-card"><div class="label">Enabled skills</div><div class="value">${state.enabledSkills.length}</div></div><div class="stat-card"><div class="label">Saved context</div><div class="value">${state.savedContext ? 'Available' : 'Empty'}</div></div></div>
      <div class="panel attk-form"><div class="panel-header"><div><div class="panel-title">ATTK configuration report</div><div class="page-sub">Exports provider name and settings, enabled skill descriptions, and saved context. API keys are never included.</div></div></div><button class="btn primary" id="attkExportReport">Export report</button><span id="attkReportStatus" class="status-msg" role="status"></span></div>`;
    try {
      const config = await window.api.siem.ai.getConfig();
      const providerName = config.provider === 'openai-compatible' ? (/openai\.com/i.test(config.baseUrl) ? 'OpenAI' : /deepseek/i.test(config.baseUrl) ? 'DeepSeek' : /googleapis\.com|generativelanguage/i.test(config.baseUrl) ? 'Google Cloud' : 'OpenAI-compatible API') : 'Anthropic Claude';
      const value = document.getElementById('attkReportProvider'); if (value) value.innerHTML = config.configured ? `${brandLogoHtml(providerName, 'attk-provider-logo')}${attkEscape(providerName)}` : 'Not configured';
      if (value) wireBrandLogos(value);
    } catch (_) { const value = document.getElementById('attkReportProvider'); if (value) value.textContent = 'Unavailable'; }
    document.getElementById('attkExportReport').addEventListener('click', () => {
      const latest = readAttkState();
      window.api.siem.ai.getConfig().then((config) => {
        const report = { product: 'Syscan ATTK', exportedAt: new Date().toISOString(), aiProvider: { provider: config.provider, model: config.model, baseUrl: config.baseUrl, configured: config.configured }, enabledSkills: ATTK_SKILLS.filter((skill) => latest.enabledSkills.includes(skill.id)), savedContext: latest.savedContext };
        const link = document.createElement('a'); link.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' })); link.download = 'syscan-attk-report.json'; link.click(); URL.revokeObjectURL(link.href);
        document.getElementById('attkReportStatus').textContent = 'Report exported. No API key was included.';
      }).catch((error) => { document.getElementById('attkReportStatus').textContent = `Could not build report: ${error.message || error}`; });
    });
  }
}
