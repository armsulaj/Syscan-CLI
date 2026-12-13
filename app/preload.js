const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('api', {
  init: () => ipcRenderer.invoke('app:init'),
  relaunchAdmin: () => ipcRenderer.invoke('app:relaunchAdmin'),
  checkUpdate: () => ipcRenderer.invoke('app:checkUpdate'),
  openReportsFolder: () => ipcRenderer.invoke('app:openReportsFolder'),
  openReport: (name) => ipcRenderer.invoke('app:openPath', name),

  listReports: () => ipcRenderer.invoke('reports:list'),
  deleteReport: (name) => ipcRenderer.invoke('reports:delete', name),
  compareReports: (a, b) => ipcRenderer.invoke('reports:compare', a, b),
  exportReport: (title, data, format, appType) => ipcRenderer.invoke('report:export', title, data, format, appType),
  getScoreHistory: () => ipcRenderer.invoke('reports:scoreHistory'),

  runDiag: (key) => ipcRenderer.invoke('diag:run', key),
  runFull: () => ipcRenderer.invoke('diag:full'),

  listStartupManaged: () => ipcRenderer.invoke('startup:listManaged'),
  toggleStartupItem: (data) => ipcRenderer.invoke('startup:toggle', data),
  listRestorePoints: () => ipcRenderer.invoke('restorepoints:list'),
  createRestorePoint: (description) => ipcRenderer.invoke('restorepoints:create', description),

  startLive: () => ipcRenderer.send('live:start'),
  stopLive: () => ipcRenderer.send('live:stop'),
  onLiveUpdate: (callback) => {
    ipcRenderer.removeAllListeners('live:update');
    ipcRenderer.on('live:update', (_event, data) => callback(data));
  },

  openExternal: (url) => ipcRenderer.invoke('app:openExternal', url),
  pickServiceAccountFile: () => ipcRenderer.invoke('app:pickServiceAccountFile'),

  siem: {
    overview: () => ipcRenderer.invoke('siem:overview'),

    listLogs: () => ipcRenderer.invoke('siem:logs:list'),
    deleteLog: (id) => ipcRenderer.invoke('siem:logs:delete', id),
    promoteLogToAlert: (id, overrides) => ipcRenderer.invoke('siem:logs:promoteToAlert', id, overrides),

    listAlerts: () => ipcRenderer.invoke('siem:alerts:list'),
    updateAlert: (id, patch) => ipcRenderer.invoke('siem:alerts:update', id, patch),
    deleteAlert: (id) => ipcRenderer.invoke('siem:alerts:delete', id),
    promoteAlertToCase: (id, overrides) => ipcRenderer.invoke('siem:alerts:promoteToCase', id, overrides),

    listCases: () => ipcRenderer.invoke('siem:cases:list'),
    createCase: (data) => ipcRenderer.invoke('siem:cases:create', data),
    updateCase: (id, patch) => ipcRenderer.invoke('siem:cases:update', id, patch),
    addCaseNote: (id, note, author) => ipcRenderer.invoke('siem:cases:addNote', id, note, author),
    deleteCase: (id) => ipcRenderer.invoke('siem:cases:delete', id),
    exportIncidentReport: (id) => ipcRenderer.invoke('siem:cases:exportIncidentReport', id),

    listAnalysts: () => ipcRenderer.invoke('siem:analysts:list'),
    createAnalyst: (data) => ipcRenderer.invoke('siem:analysts:create', data),
    deleteAnalyst: (id) => ipcRenderer.invoke('siem:analysts:delete', id),

    listConnections: () => ipcRenderer.invoke('siem:connections:list'),
    deleteConnection: (id) => ipcRenderer.invoke('siem:connections:delete', id),

    canary: {
      create: (data) => ipcRenderer.invoke('siem:canary:create', data),
      addManual: (data) => ipcRenderer.invoke('siem:canary:addManual', data),
      listTriggers: () => ipcRenderer.invoke('siem:canary:triggers:list'),
      recordTrigger: (data) => ipcRenderer.invoke('siem:canary:recordTrigger', data),
      deleteTrigger: (id) => ipcRenderer.invoke('siem:canary:triggers:delete', id),
    },
    rules: {
      list: () => ipcRenderer.invoke('siem:rules:list'),
      create: (data) => ipcRenderer.invoke('siem:rules:create', data),
      update: (id, patch) => ipcRenderer.invoke('siem:rules:update', id, patch),
      delete: (id) => ipcRenderer.invoke('siem:rules:delete', id),
    },
    search: {
      global: (query) => ipcRenderer.invoke('siem:search:global', query),
    },
    firebase: {
      test: (serviceAccountJson) => ipcRenderer.invoke('siem:firebase:test', serviceAccountJson),
      save: (data) => ipcRenderer.invoke('siem:firebase:save', data),
      pullUsers: () => ipcRenderer.invoke('siem:firebase:pullUsers'),
      pullFirestore: (collectionPath) => ipcRenderer.invoke('siem:firebase:pullFirestore', collectionPath),
    },
    gcloud: {
      test: () => ipcRenderer.invoke('siem:gcloud:test'),
      pullLogs: (filter) => ipcRenderer.invoke('siem:gcloud:pullLogs', filter),
    },
    vercel: {
      test: (token) => ipcRenderer.invoke('siem:vercel:test', token),
      save: (data) => ipcRenderer.invoke('siem:vercel:save', data),
      pullDeployments: () => ipcRenderer.invoke('siem:vercel:pullDeployments'),
    },
    notify: {
      resendTest: (apiKey) => ipcRenderer.invoke('siem:notify:resend:test', apiKey),
      resendSave: (data) => ipcRenderer.invoke('siem:notify:resend:save', data),
      resendSend: (data) => ipcRenderer.invoke('siem:notify:resend:send', data),
      smtpTest: (config) => ipcRenderer.invoke('siem:notify:smtp:test', config),
      smtpSave: (config) => ipcRenderer.invoke('siem:notify:smtp:save', config),
      smtpSend: (data) => ipcRenderer.invoke('siem:notify:smtp:send', data),
    },
    discord: {
      test: (webhookUrl) => ipcRenderer.invoke('siem:discord:test', webhookUrl),
      save: (data) => ipcRenderer.invoke('siem:discord:save', data),
      sendTest: () => ipcRenderer.invoke('siem:discord:sendTest'),
    },
    steam: {
      test: (apiKey) => ipcRenderer.invoke('siem:steam:test', apiKey),
      save: (data) => ipcRenderer.invoke('siem:steam:save', data),
      pullBans: () => ipcRenderer.invoke('siem:steam:pullBans'),
    },
    imap: {
      test: (config) => ipcRenderer.invoke('siem:imap:test', config),
      save: (config) => ipcRenderer.invoke('siem:imap:save', config),
      pull: () => ipcRenderer.invoke('siem:imap:pull'),
    },
    superwall: {
      ingest: (pastedJson) => ipcRenderer.invoke('siem:superwall:ingest', pastedJson),
    },
    osint: {
      saveKey: (data) => ipcRenderer.invoke('siem:osint:saveKey', data),
      virustotal: (kind, value) => ipcRenderer.invoke('siem:osint:virustotal', { kind, value }),
      abuseipdb: (ip) => ipcRenderer.invoke('siem:osint:abuseipdb', ip),
      urlscanSearch: (domain) => ipcRenderer.invoke('siem:osint:urlscanSearch', domain),
      urlscanSubmit: (url) => ipcRenderer.invoke('siem:osint:urlscanSubmit', url),
      apivoid: (ip) => ipcRenderer.invoke('siem:osint:apivoid', ip),
      hibpBreach: (email) => ipcRenderer.invoke('siem:osint:hibpBreach', email),
      hibpPassword: (password) => ipcRenderer.invoke('siem:osint:hibpPassword', password),
      whois: (domain) => ipcRenderer.invoke('siem:osint:whois', domain),
      qrDecode: (imageUrl) => ipcRenderer.invoke('siem:osint:qrDecode', imageUrl),
      cybercheck360: (url) => ipcRenderer.invoke('siem:osint:cybercheck360', url),
      addLogFromResult: (data) => ipcRenderer.invoke('siem:osint:addLogFromResult', data),
    },
    ai: {
      getConfig: () => ipcRenderer.invoke('siem:ai:getConfig'),
      saveConfig: (data) => ipcRenderer.invoke('siem:ai:saveConfig', data),
      chat: (history, context) => ipcRenderer.invoke('siem:ai:chat', history, context),
    },
    threatintel: {
      fetch: (tool) => ipcRenderer.invoke('siem:threatintel:fetch', tool),
      pull: (tool) => ipcRenderer.invoke('siem:threatintel:pull', tool),
    },
    settings: {
      getNotifications: () => ipcRenderer.invoke('siem:settings:getNotifications'),
      saveNotifications: (data) => ipcRenderer.invoke('siem:settings:saveNotifications', data),
      getRetention: () => ipcRenderer.invoke('siem:settings:getRetention'),
      saveRetention: (data) => ipcRenderer.invoke('siem:settings:saveRetention', data),
      exportEnv: () => ipcRenderer.invoke('siem:settings:exportEnv'),
    },
  },
});
