const nodemailer = require('nodemailer');

// Presets so the UI can offer "Gmail" / "Outlook" as one-click choices instead of
// making the user know SMTP host/port details. Both require an app password
// (Gmail: Google Account > Security > App Passwords; Outlook: similar modern-auth
// app password flow) since plain account passwords are blocked by both providers.
const PRESETS = {
  gmail: { host: 'smtp.gmail.com', port: 465, secure: true },
  outlook: { host: 'smtp.office365.com', port: 587, secure: false },
};

function buildTransport({ provider, host, port, secure, user, pass }) {
  const preset = PRESETS[provider];
  const config = preset
    ? { ...preset, auth: { user, pass } }
    : { host, port: Number(port) || 587, secure: !!secure, auth: { user, pass } };
  return nodemailer.createTransport(config);
}

async function testConnection(config) {
  const transporter = buildTransport(config);
  await transporter.verify();
  return { ok: true };
}

async function sendEmail(config, { to, subject, html, text }) {
  const transporter = buildTransport(config);
  const info = await transporter.sendMail({
    from: config.user,
    to,
    subject,
    html,
    text: text || undefined,
  });
  return { ok: true, id: info.messageId };
}

module.exports = { testConnection, sendEmail, PRESETS };
