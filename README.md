<img src="app/assets/Syscan_logo.png" width="160">

# Syscan
Syscan is a Windows diagnostic, monitoring, and local-first security toolkit. It ships two ways to
run it: a self-contained Batch + PowerShell command-line tool, and a full Electron desktop app built
on top of the same diagnostics. Capabilities include real-time performance monitoring, hardware
diagnostics, network analysis, security auditing, and multi-format report generation — all without
installing an agent or creating a cloud account.

The desktop app extends the CLI's diagnostics into three modes from one sidebar: **Syscan CLI** (a
dashboard over the same checks), **Syscan SIEM** (a local-first SIEM/XDR layer with alerting, case
management, and OSINT lookups), and **Syscan ATTK** (a placeholder for an upcoming AI red-teaming
mode).

## Security Note
Syscan SIEM can connect to third-party services you configure yourself (email, Discord, cloud
logging, OSINT lookup APIs, and similar) and stores their credentials in a local, OS-encrypted
vault. No integration is enabled by default, and no diagnostic data leaves the machine unless you
explicitly export a report or configure one of these integrations.

## Install
To run Syscan's command-line tool, no installation is required:
* Clone or download this repository
* Run `syscan.bat` from a Command Prompt opened in the repository root
  - With no arguments, this launches the interactive menu
  - With an option (e.g. `syscan.bat cpu`), it runs non-interactively for scripting

To run the packaged desktop app instead:
* Double-click [`Open Syscan App.cmd`][open-app] in the repository root

## Build
To build the desktop app from this source repository:

##### Install build tools:
* [Node.js][nodejs] (LTS)
* npm (bundled with Node.js)

##### Download and extract the source:
```
git clone https://github.com/armsulaj/Syscan-CLI.git
cd Syscan-CLI
```

##### Install dependencies and run from source:
```
cd app
npm install
npm start
```

##### Package a standalone Windows build:
```
npm run dist
```
The packaged build is written to `app/dist/`, as a plain `.exe` folder with no installer. Run
[`app/scripts/create-shortcuts.ps1`][create-shortcuts] afterward to create matching Desktop and
Start Menu shortcuts. See [`app/README.md`][app-readme] for more detail on running it from source,
rebuilding after a change, or pinning it to the taskbar.

## Command-Line Usage
```
syscan.bat <option>
```
Available options: `os`, `cpu`, `ram`, `gpu`, `storage`, `diskhealth`, `drivers`, `processes`,
`topprocesses`, `network`, `ports`, `connections`, `wifi`, `startup`, `schedtasks`, `services`,
`programs`, `updates`, `pendingreboot`, `uptime`, `users`, `firewall`, `defender`, `antivirus`,
`battery`, `score`, `events`, `temp`, `full`

## Develop

### Syscan CLI mode
The CLI's diagnostics as a dashboard: system health gauges, a live monitor with a Process Explorer
table, a category page per diagnostic (including Disk S.M.A.R.T. health and a Critical/Error-only
Quick Event Viewer), a Startup Programs manager with an Enable/Disable toggle, System Restore point
listing/creation, report history with one-click "Open," a Score Trend chart built from saved
reports, and a report comparison tool.

### Syscan SIEM mode
A local-first, OSINT-leaning SIEM/XDR layer with a Wazuh-inspired UI and an Exabeam-style visual
pass (left accent bar on the active nav item, top accent line on panels/stat tiles, bold gradient
stat numbers).

- **Navigation & dashboard** — collapsible, grouped Operations / Threat Intelligence / Management
  nav; a SOC-style dashboard with an animated Signal Flow funnel widget and charts; a global search
  bar across Logs/Alerts/Cases.
- **Threat hunting** — filterable tables that hide Informational/Low noise by default, and a MITRE
  ATT&CK tactics view.
- **Alerts & cases** — a Defender/Sentinel-style dense, filterable table whose rows open a slide-in
  side panel (quick triage for an alert; quick-preview with an "Open Full Case" button for a case)
  instead of navigating away. Logs flow into alerts via user-defined **Detection Rules**, not a fixed
  per-source severity mapping; near-duplicate alerts are automatically correlated/deduped; alerts
  escalate into cases/incidents with local analyst assignment; attachable **Case Playbooks**
  (Phishing Response, Malware Containment, Account Compromise) have live, tickable
  Containment/Eradication/Recovery checklists; a configurable auto-retention policy (30 days by
  default) applies; and alerts can notify via desktop, email, and a **Discord webhook** above a
  configurable severity threshold.
- **Honey Nest** — canary-token inventory, trigger history, and a small topology view.
- **Integrations** — an encrypted local credential vault backs Canary Tokens (with an optional alert
  webhook), Firebase/Firestore/Identity, Google Cloud Logging, Vercel, email notifications via Resend
  or Gmail/Outlook SMTP, **Discord** (outbound webhook alerts), **Steam/Anti-Cheat** (ban-status
  polling), **Email (IMAP)** (a dependency-free inbox watcher), and **Superwall** (paste-to-ingest,
  since it can't host a public webhook endpoint) — all summarized in a connections status table, with
  a one-click `.env` export of every saved credential.
- **OSINT lookups** — VirusTotal, AbuseIPDB, URLScan.io, APIVoid, HaveIBeenPwned, WHOIS/RDAP, QR
  tools, site screenshots, CyberCheck360, and TinEye/Browserling run inline from a case's detail page
  rather than as a standalone tab.
- **Public Threat Intel** — a free, fully keyless feed page (CISA KEV, The Hacker News, GDELT
  geopolitical news) grouped into categorized sections, auto-fetched on open, with each article
  readable via a collapsible in-app side drawer.
- **Reporting** — cases generate a Syscan-branded Security Incident Report PDF on demand (and
  automatically the moment a case is closed). Saved reports live under `reports/<cli|siem>/` — one
  subfolder per app, so CLI diagnostics and SIEM reports never mix — with each filename carrying its
  title and the generation date/hour.
- **Syscan AI Assistant** — a floating, Nova-style assistant available in CLI, SIEM, and ATTK (bring
  your own key — Claude or an OpenAI-compatible endpoint). It keeps a separate conversation per app,
  receives the active app/page name as context, and never reads page data or takes app actions on its
  own. The SIEM nav also includes an AI Roadmap page with 50 searchable, AI-generated feature ideas.

### Syscan ATTK mode
Not built yet (AI red-teaming, Picus-style) — a placeholder page exists so the product already reads
as three apps.

Each mode is its own color and logo (Syscan CLI green, Syscan SIEM teal/indigo, Syscan ATTK red,
sharing a ribbon "S" mark), with a twinkling starfield canvas behind the whole app.

## Contribute
Issues and pull requests are welcome. For CLI changes, keep `syscan.bat` dependency-free (pure
Batch + PowerShell, no external binaries assumed). For desktop app changes, keep new integrations
opt-in and behind the existing credential vault rather than introducing a new storage mechanism.

## License
Syscan is released under the [MIT License][license].

## Privacy
Diagnostics and reports stay local unless you export them or configure an integration yourself. The
only outbound network calls Syscan makes on its own are the explicit "Check for Updates" action
(against this repository's `VERSION` file) — nothing phones home on startup, and no integration is
contacted unless you've connected it.

[open-app]: Open%20Syscan%20App.cmd
[nodejs]: https://nodejs.org/
[create-shortcuts]: app/scripts/create-shortcuts.ps1
[app-readme]: app/README.md
[license]: LICENSE
