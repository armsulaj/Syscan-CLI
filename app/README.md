# Syscan CLI / Syscan SIEM / Syscan ATTK — Desktop App

One Electron shell, three distinct products, switchable from the sidebar —
the file layout mirrors that split:

```
src/
  shared/   <- app.js (mode switch, nav, boot), shared.js (render helpers)
  cli/      <- renderer.js (Syscan CLI)
  siem/     <- siem.js (Syscan SIEM)
  attk/     <- attk.js (Syscan ATTK — placeholder for now)
lib/
  siem/     <- siem-ipc.js, store.js, vault.js, integrations/* (Syscan SIEM's backend)
assets/     <- brand logos (combined mark + one per product), used in the
               sidebar and as the app window icon
scripts/    <- create-shortcuts.ps1 (Desktop + Start Menu shortcuts)
main.js     <- Syscan CLI's own diagnostic handlers + bootstraps both
```

- **Syscan CLI** (green) — the same diagnostics as `syscan.bat`, with a
  dashboard, live monitor, report history and a report comparison tool.
- **Syscan SIEM** (teal/indigo, Wazuh-inspired) — a local-first, OSINT-leaning
  SIEM: logs flow into alerts, alerts escalate into cases/incidents, with
  local analyst profiles and a user-configurable auto-retention (30 days by
  default; cases/alerts/logs are deleted after that many days unless
  explicitly saved).
- **Syscan ATTK** (red, reserved) — not built yet. Will be AI-driven red
  teaming (Picus-style attack simulation) feeding straight into Syscan SIEM.
  Currently a single placeholder page so the product reads as three apps
  from day one.

The sidebar brand mark (and the app's window/taskbar icon) switches to the
matching per-product logo in `assets/` as you switch modes — a green
terminal-chevron "S" for CLI, a blue shield "S" for SIEM, a red sword "S" for
ATTK, all cut from the same ribbon "S" mark used as the combined app icon.

## How to run it

**Option A — standalone folder (no Node/npm needed):**

The updated build is in `dist/Syscan - SIAT, SIEM and AI Pentesting Tool-win32-x64/`.
It's a plain `.exe` (not an installer/MSI) — launch `Syscan - SIAT, SIEM and AI
Pentesting Tool.exe` in that folder. If you move/rebuild the `dist` folder,
re-create the Desktop and Start menu shortcuts with:

```
powershell -ExecutionPolicy Bypass -File app\scripts\create-shortcuts.ps1
```

Windows blocks scripts from pinning an app to the taskbar directly (disabled
since Windows 10 1809, to stop installers/malware from doing it silently) —
that one step needs a manual right-click: Start menu → search "Syscan CLI" →
**Pin to taskbar** (or right-click the Desktop shortcut → **Pin to
taskbar**).

**Option B — development mode:**

```
cd app
npm install
npm start
```

## Rebuild the standalone folder after a code change

There's no installer/auto-updater yet — `npm run dist` only packages the
Electron runtime shell. Because this repo is edited in an environment where
Node's zip extraction of binary-heavy archives is unreliable, the folder is
assembled by hand instead of trusting `electron-packager`'s output directly:

1. Copy `main.js`, `preload.js`, `package.json`, `lib/`, `src/` into
   `dist/Syscan - SIAT, SIEM and AI Pentesting Tool-win32-x64/resources/app/`.
2. Inside that copied folder, run `npm install --omit=dev` (installs
   `firebase-admin`, `nodemailer`, etc. — no native/zip issues, ordinary
   npm tarballs).
3. The Electron runtime itself (`dist/Syscan - SIAT, SIEM and AI Pentesting Tool-win32-x64/*`) doesn't need to
   change unless the Electron version is bumped.

## Syscan CLI

Beyond the original diagnostic catalog (`syscan.bat` parity):

- **Process Explorer** (Live Monitor page) — a live-refreshing (every 3s) top
  CPU / top memory process table alongside the existing CPU/RAM/Disk/Network
  gauges, reusing the same `systeminformation` process data as "Top
  Processes."
- **Disk S.M.A.R.T. Health** (Hardware) — `Get-PhysicalDisk | Get-StorageReliabilityCounter`:
  health/operational status plus, where the drive's driver exposes them,
  temperature, wear, power-on hours and read/write error counts (not every
  NVMe controller reports the reliability counters — the panel just shows
  what's actually available rather than guessing).
- **Startup Programs manager** (System) — the existing read-only enumeration
  now has an Enable/Disable toggle per entry, backed by the same
  `StartupApproved` registry flag Task Manager's Startup tab and Settings →
  Apps → Startup use, so a toggle here takes effect the same way.
- **Quick Event Viewer** (System) — Critical/Error events from **both**
  System and Application logs merged into one time-sorted view, separate from
  the existing all-levels, System-only "Event Logs" item.
- **Score Trend** (Reports page) — a small inline-SVG line chart plus a
  table, built from previously exported reports that happened to include a
  system score (a Full Scan export, or a direct Score export) rather than a
  separate tracked history — export periodically to build a trend.
- **System Restore Points** (Tools page) — list existing restore points
  (`Get-ComputerRestorePoint`) and create a new one
  (`Checkpoint-Computer -RestorePointType MODIFY_SETTINGS`) with an optional
  description. Listing restore points needs administrator privileges on most
  systems.

## Syscan SIEM

### Data model

Logs → Alerts → Cases/Incidents, stored as local JSON under Electron's
`userData` folder (not in the repo, not in `reports/`). Nothing is sent
anywhere except direct calls to the services you connect.

- **Cases** carry Severity, Title, Description, Assigned To (from the local
  Analysts list), a free-text "path of execution/attack/logs" field, Status
  (open/in-progress/closed), and a timeline of investigation notes.
- Logs, alerts and cases are swept hourly; anything older than the retention
  period is deleted unless marked "Saved" (the pin toggle on a case, or
  `saved: true` on a log/alert). Retention defaults to 30 days and is
  user-configurable under Integrations → "Auto-Retention".
- **Alert correlation/dedup**: a new alert is only inserted if there's no
  open/acknowledged alert from the same source with a near-identical message
  (numbers/hex strings normalized out) created within the last 24h —
  otherwise the existing alert's `count` is incremented and its related logs
  merged in, so one noisy source doesn't flood the Alerts page with
  duplicates of the same thing.
- AI is a core analyst workflow direction. Today, the assistant uses
  context supplied in chat; local data access and reviewed in-app actions are
  roadmap capabilities. The SIEM's AI Roadmap page presents 50 AI-generated
  feature ideas and can be searched by title or description.
- **Alerts default to hiding Informational/Low severity** noise — only what
  actually needs a human look (Medium/High/Critical, plus anything flagged as
  deception below) shows by default. A "Show Informational & Low" checkbox on
  the Alerts page reveals everything; the retention sweep still applies
  either way, so hidden alerts aren't deleted early, just out of the way.
- **Honey Nest/deception alerts** (anything whose source matches
  `canary`/`honeytoken`/`deception`) get a 🌲 marker and a purple "HONEY"
  badge so a honeytoken trip stands out from ordinary alert noise, on top of
  the dedicated Honey Nest page (see below).
- **Alert notifications**: a desktop OS notification and/or an email (via
  whichever of Resend/SMTP is configured under Integrations) can fire for
  every new alert at or above a severity threshold you pick, configured on
  the Integrations page under "Alert Notification Settings."

### Connections (integrations)

Credentials are encrypted at rest with Electron's `safeStorage` (OS-backed —
DPAPI on Windows) and never leave the machine except in direct calls to the
service they're for.

Working now:
- **Canary Tokens** — create tokens via canarytokens.org's public form
  endpoint (undocumented/unofficial, so treat it as best-effort; there's a
  manual "Add Existing Token" fallback). Automatic trigger-to-alert needs an
  inbox watcher, which lands with the Email integration.
- **Firebase / Firestore / Identity** — connect with a service account JSON
  (in-app tutorial included), pull recent Auth sign-ins and Firestore
  collection documents into Logs.
- **Google Cloud Logging** — reuses the Firebase service account (a Firebase
  project is a GCP project) to pull Cloud Logging entries into Logs.
- **Vercel** — personal access token, pulls recent deployments into Logs.
- **Resend** (email notifications) — API key + From address, sends alert/case
  notifications with no SMTP setup.
- **Gmail / Outlook (SMTP)** — email address + app password (not your normal
  login password), for sending notifications through an existing mailbox.
- **Discord** (outbound alert notifications) — an incoming webhook URL; new
  alerts at/above the notification severity threshold post there as a
  severity-colored embed, same trigger point as the email channels.
- **Steam / Anti-Cheat** (ban-status polling) — a Steam Web API key plus the
  SteamID64s to watch; "Pull Ban Status" checks VAC/game/community/economy
  ban status for each and logs it (high severity on a VAC or game ban).
- **Email (IMAP)** — a hand-rolled minimal IMAP client (no external
  dependency), watches an inbox for new mail and logs each one (e.g. a Canary
  Token email trigger). Polls automatically every 5 minutes once connected,
  or "Pull New Mail" on demand; tracks a UID high-water mark per mailbox so
  the same message is never logged twice, and never marks mail as read.
- **Superwall** — Superwall's webhooks need a public HTTPS endpoint this
  local-first app can't host, so instead an event payload copied from the
  Superwall dashboard (Settings → Webhooks → Send test event) is pasted in
  and ingested directly.

### Secrets export

Integrations → "Secrets Export" writes every saved API key, token and
webhook URL — decrypted — to a `.env` file at a location you choose via the
native Save dialog, named `CONNECTIONID_SECRETKEY=value` per line. Meant for
backup or moving credentials to another machine; keep the resulting file
private, same as any other plaintext secrets file.

The Integrations page opens with a **Connections Overview** status table — a
compact on/off dot per configured connection (OSINT keys, Resend/SMTP, Canary
Tokens, Firebase, Vercel), its type, and when it was last updated, so you can
see what's live at a glance instead of opening every panel.

Canary Tokens now also accepts an optional **webhook URL** at creation time,
so triggers can be delivered straight to an endpoint (e.g. a Discord webhook)
without needing an inbox watcher. See the in-app docs link to
[canarytokens.org/nest](https://canarytokens.org/nest/) for background.

Coming soon (listed in-app under Integrations with a docs link + redirect
button, so the roadmap is honest about what's real vs. planned): Azure &
Windows Environment (cloud hosting of the SIEM itself). (The Syscan AI
Assistant, listed here in earlier drafts, is now built — see below.)

### Detection Rules (nav: Operations)

A lightweight alternative to the Threat Intel pipeline's fixed per-source
severity mapping: "if message matches X and source = Y → create alert at
severity Z", evaluated against every newly ingested log the moment it comes
in (any of them — a manual OSINT add, Firebase/Vercel/Google Cloud pulls,
Threat Intel pulls). Pattern is a case-insensitive "contains" match by
default, or a `/regex/i` literal; source filter is optional (blank matches
any source). Matching logs go through the same alert-correlation/dedup path
as everything else, and respect the notification settings. Rules can be
toggled on/off or deleted from the Detection Rules page without losing their
history.

### Honey Nest (nav: Operations)

A dedicated page pulling together what was previously scattered across
Integrations and an alert badge:

- **Topology** — a small diagram of each canary token and how many times
  it's been triggered, flowing into a single "Alerts & Cases" node, so you
  can see at a glance whether any deception asset has ever actually fired.
- **Token inventory** — a read-only list of configured canary tokens (create
  or remove them from Integrations → Canary Tokens, unchanged).
- **Trigger history + "Log a Trigger"** — canarytokens.org has no documented
  API for this app to poll for triggers, and the app doesn't host a public
  endpoint to receive its webhook, so a real-world trigger (noticed via its
  alert email or webhook payload) is recorded here by hand. Each recorded
  trigger is kept in a history list **and** raised as a high-severity alert
  (deduped like any other alert), so it flows into the normal
  Logs → Alerts → Cases pipeline instead of being a dead end.

### Case Playbooks (case detail page)

Canned response checklists — **Phishing Response**, **Malware Containment**,
**Account Compromise** — attachable to any case from its detail page. Steps
are grouped by **Containment / Eradication / Recovery**, the same three
phases the Incident Report PDF already uses, and are ticked off live as work
happens rather than only existing as a static, always-unchecked template at
export time. A case can have at most one playbook attached at a time;
removing it clears the checklist (the case itself is untouched).

### Global Search (SIEM mode, all pages)

A single search bar above the page content (SIEM mode only) queries Logs,
Alerts and Cases together instead of using each page's own filter bar one at
a time. Results are grouped by type; clicking one navigates straight to its
page (a case result opens directly into that case's detail view).

### PDF reports

Reports are generated as PDFs (via Electron's own print-to-PDF, no external
dependency), rendered from an HTML template so they come out as a proper
document rather than a wall of JSON:

- **Security Incident Report** — from a Case's detail page, "Generate
  Incident Report (PDF)" fills a SOC-style incident report template
  (executive summary, key times, incident details, severity guide, affected
  assets, timeline, evidence blocks, log evidence, IOCs, attack-stage
  analysis, root cause, response actions, communication, recommendations,
  lessons learned, sign-off) with whatever the case already has — title,
  severity, status, timeline, the "path of execution/attack/logs" field —
  and leaves the rest as a blank, printable section ready for a human (or a
  future AI assist) to fill in by hand. The template's structure and sections
  come from a real SOC incident-report template, reskinned with Syscan's own
  branding and colors.
- **Public Threat Intel reports** — each category's "Generate Report" builds
  an in-app readable write-up (rendered from the data currently loaded for
  that category), and "Download PDF" exports that same write-up as a
  Syscan-branded PDF.
- A case's Incident Report PDF is also generated and saved **automatically**
  the moment its status is set to Closed, in addition to the on-demand
  "Generate Incident Report (PDF)" button on the case detail page.

More report templates (provided externally) can be dropped into
`lib/siem/reports/` the same way the incident report was: a function that
takes whatever data is available and returns a standalone HTML document,
which `exportReport(title, html, 'pdf', 'siem')` turns into a PDF via a
hidden offscreen window's print-to-PDF, saved under `reports/siem/`.

### OSINT Tools (inline only — case detail page)

Every tool below is a real, working integration — not a stub. Where a key is
needed it's entered once, encrypted at rest, and reused:

- **VirusTotal** — URL/IP/domain/hash reputation (free API key).
- **AbuseIPDB** — IP abuse reports (free API key).
- **URLScan.io** — searching recent scans by domain is free & keyless;
  submitting a new scan needs a free key.
- **APIVoid** (URLVoid's successor) — IP reputation (free trial key).
- **HaveIBeenPwned** — breach search needs a paid key (HIBP dropped free
  breach-search access in 2024); checking a password is free & keyless via
  k-anonymity (only a 5-character SHA-1 prefix ever leaves this machine,
  never the password).
- **WHOIS/RDAP** — free & keyless domain registration lookups.
- **QR Code Tools** — free & keyless generate/decode via goqr.me.
- **Site Screenshot** — free & keyless embed via thum.io (the same "just an
  `<img src=...>`" trick an embedded video thumbnail uses).
- **CyberCheck360** — URL sandbox detonation (free-plan API key).
- **TinEye / Browserling** — neither has a free public API, so these just
  open the right page directly (reverse-image search / a disposable remote
  browser) with one click.

There is no standalone OSINT Tools nav page — every tool above runs inline
from a case's detail page (**Quick OSINT Lookup**), so an analyst (or, later,
the AI assistant) runs a lookup against an IOC without leaving the
investigation, and drops the result straight into the case timeline as a
note.

### Public Threat Intel (nav: Threat Intelligence, alongside MITRE ATT&CK)

Free, fully keyless public feeds, grouped into collapsible sections by
category — **Vulnerabilities (CVEs)** and **Industry & Geopolitical News**.
Every feed **auto-fetches the moment the page opens** (no manual "Load"
click — a "Refresh" button re-fetches on demand), and can be pulled straight
into Logs with a built-in default severity per source (e.g. a CISA entry
with known ransomware use comes in as `critical`) rather than a full custom
rules editor — the simpler of the two options, by design:

- **CISA Known Exploited Vulnerabilities** (Vulnerabilities/CVEs) — the
  official KEV catalog (free & keyless, published JSON feed); each entry
  links to its NVD detail page.
- **The Hacker News** (Industry & Geopolitical News) — recent security
  articles from its public RSS feed (`thehackernews.com`).
- **Geopolitical News** (Industry & Geopolitical News) — via GDELT's DOC 2.0
  API (free & fully keyless, no sign-up); GDELT itself asks callers to stay
  under one request every 5 seconds per IP, which normal manual use is well
  under.


Every item has a **Read Article** button that opens the real source page in
a collapsible right-side drawer (an in-app `<webview>`, with an "Open
Externally" button for the OS's default browser) instead of a separate
pop-up window, so reading an article never leaves the current page.
"Export JSON" (a raw data dump of whatever's currently loaded) is still
available per feed.

### Syscan AI Assistant (bring your own key)

A floating assistant button using `assets/Syscan-AI.png` is available in
Syscan CLI, SIEM and ATTK. Each app has its own conversation, and the panel
shows the active app and page. The assistant sends those names as context,
not page data. Set up the shared provider key under SIEM → Integrations → AI
Assistant, with a choice of:

- **Claude (Anthropic)** — calls the official `@anthropic-ai/sdk`, defaulting
  to `claude-opus-5-5` (editable).
- **OpenAI-compatible** — one code path (raw HTTPS to `POST
  {baseUrl}/chat/completions`) that covers any provider exposing that shape:
  OpenAI/ChatGPT itself, DeepSeek, and Gemini via its OpenAI-compatibility
  endpoint, by pointing `baseUrl` at each provider's own URL.

Syscan is designed as an AI-first workspace. The assistant cannot read page
data or take actions in the app automatically. Treat its conclusions as
suggestions for analyst review.

### Galaxy background (app-wide)

A dependency-free `<canvas>` starfield (twinkling stars, occasional shooting
stars) sits behind the whole app in every mode, layered on top of the
existing per-mode nebula glow (the radial-gradient `--bg-grad` colors,
unchanged). Hand-rolled rather than a pulled-in particle library — this
project has no bundler, so a plain script keeps it zero-dependency and
guaranteed to work fully offline in the packaged app.

### SIEM UI (Wazuh-inspired, Exabeam-styled)

The SIEM side of the app is laid out like a dedicated security platform
rather than a settings page. On top of the Wazuh-inspired teal/indigo
palette, panels and stat tiles got an Exabeam-style visual pass: a left
accent bar on the active nav item, a top accent line on every panel/stat
card, and bold gradient-filled stat numbers — the Signal Flow widget below
keeps its own look exactly as before:

- **Grouped sidebar**: Operations (Security Overview, Threat Hunting, Alerts,
  Cases & Incidents, Honey Nest, Detection Rules), Threat Intelligence (MITRE
  ATT&CK, Public Threat Intel), Management (Analysts, Integrations). OSINT
  Tools has no nav entry — it's reachable only from a case's detail page.
- **Global search bar**, above the page content in every SIEM page, queries
  Logs/Alerts/Cases together (see Global Search above).
- **Security Overview** is a SOC-style dashboard: a stat ribbon, a "Signal
  Flow" funnel widget (Logs → Alerts → Open Cases, with a % kept at each
  stage and an animated traveling dot along each connecting line), an
  alerts-by-severity donut chart, a 24h log-volume bar chart, top log
  sources, and recent alerts/cases — all pure SVG/CSS, no charting library.
- **Threat Hunting** (the old "Logs" page) has a filter bar (free text,
  severity, source), severity-colored left borders per row, and an
  expandable "raw" payload per event.
- **Alerts and Cases** are Defender/Sentinel-style: the list stays a dense,
  filterable table, but clicking a row opens a slide-in side panel instead of
  navigating away — a quick triage pane for an alert (status badges,
  Acknowledge/Dismiss/Open Case) or a quick-preview pane for a case (status,
  details, latest timeline entry, an "Open Full Case" button for the full
  investigation view). The panel is a generic `openFlyout()`/`closeFlyout()`
  helper shared by both pages, reusing the same right-side-drawer pattern as
  the Threat Intel article reader (open at the same time if both are
  triggered — different widths/z-index, so they don't collide).
- **Collapsible sidebar** — a toggle at the bottom of the nav collapses it to
  icon-only (64px), with each item's label as a hover tooltip; state persists
  across restarts (`localStorage`).
- **MITRE ATT&CK** shows the 14 tactics as a matrix with a live count of
  tagged alerts/cases per tactic. Automatic technique tagging is not built
  yet (that's the AI Triage Assistant's job later) — this view currently
  reflects a manual `technique`/`tactic` tag, same honesty-about-scope
  approach as the Coming Soon list.

## Notes

- Hardware/performance data comes from the `systeminformation` package.
- Windows-only security checks (Defender, Firewall, Antivirus/SecurityCenter2,
  pending reboot, scheduled tasks, Wi-Fi profiles, Windows Update, installed
  programs, startup items) call PowerShell directly, matching `syscan.bat`.
- Reports are written to a `reports/` folder next to the running app (or next
  to `app/` in development), in a subfolder per product — `reports/cli/`,
  `reports/siem/` (and `reports/attk/` once that product ships) — so the two
  apps' reports never mix. `exportReport(title, data, format, appType)`
  defaults `appType` to `'cli'`; SIEM call sites pass `'siem'` explicitly.
  Each filename carries the report's title and its generation date/hour.
  Reports left over from before this split are migrated into `reports/cli/`
  automatically on first launch.
