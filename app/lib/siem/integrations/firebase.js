const admin = require('firebase-admin');

function parseServiceAccount(serviceAccountJson) {
  const credentials = typeof serviceAccountJson === 'string' ? JSON.parse(serviceAccountJson) : serviceAccountJson;
  if (!credentials.project_id || !credentials.private_key || !credentials.client_email) {
    throw new Error('That does not look like a Firebase service account JSON file (missing project_id/private_key/client_email).');
  }
  return credentials;
}

function withApp(serviceAccountJson, fn) {
  const credentials = parseServiceAccount(serviceAccountJson);
  const appName = `syscan-${Date.now()}-${Math.random().toString(36).slice(2)}`;
  const app = admin.initializeApp({ credential: admin.credential.cert(credentials), projectId: credentials.project_id }, appName);
  return Promise.resolve()
    .then(() => fn(app, credentials))
    .finally(() => app.delete().catch(() => {}));
}

async function testConnection(serviceAccountJson) {
  return withApp(serviceAccountJson, async (app, credentials) => {
    const result = await app.auth().listUsers(1);
    return { ok: true, projectId: credentials.project_id, clientEmail: credentials.client_email, sampleUserCount: result.users.length };
  });
}

async function listRecentUsers(serviceAccountJson, max = 25) {
  return withApp(serviceAccountJson, async (app) => {
    const result = await app.auth().listUsers(Math.min(max, 1000));
    return result.users
      .map((u) => ({
        uid: u.uid,
        email: u.email || u.phoneNumber || '(no email)',
        disabled: u.disabled,
        provider: (u.providerData[0] || {}).providerId || 'unknown',
        created: u.metadata.creationTime,
        lastSignIn: u.metadata.lastSignInTime || null,
      }))
      .sort((a, b) => new Date(b.lastSignIn || 0) - new Date(a.lastSignIn || 0));
  });
}

async function listFirestoreDocs(serviceAccountJson, collectionPath, max = 25) {
  return withApp(serviceAccountJson, async (app) => {
    const snap = await app.firestore().collection(collectionPath).limit(Math.min(max, 200)).get();
    return snap.docs.map((d) => ({ id: d.id, path: d.ref.path, data: d.data() }));
  });
}

async function getAccessToken(serviceAccountJson) {
  return withApp(serviceAccountJson, async (app, credentials) => {
    const tokenInfo = await app.options.credential.getAccessToken();
    return { accessToken: tokenInfo.access_token, projectId: credentials.project_id };
  });
}

module.exports = { testConnection, listRecentUsers, listFirestoreDocs, getAccessToken };
