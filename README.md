# 🖥️ Syscan

Syscan is a Windows diagnostic and monitoring toolkit that provides real-time system insights, hardware information, security auditing, network diagnostics, and automated report generation — all from a single command-line interface.

## Features

- ⚡ Real-Time Performance Monitoring
  - CPU Usage
  - Memory Usage
  - Disk Usage
  - Network Activity

- 🖥️ Hardware Diagnostics
  - Operating System Information
  - CPU Details
  - RAM Analysis
  - GPU Information
  - Storage Devices & Volumes
  - Disk Health (SMART Status)
  - Driver List
  - Battery Reports
  - Temperature Monitoring

- 🌐 Network Analysis
  - Network Configuration
  - Active Connections
  - Open Ports
  - Saved Wi-Fi Profiles

- 🔒 Security Auditing
  - Windows Defender Status
  - Antivirus Product Check (Security Center)
  - Firewall Status
  - Local User Enumeration
  - Administrator Group Review

- ⚙️ System Inspection
  - Running Processes
  - Top Processes by CPU / RAM Usage
  - Startup Programs
  - Scheduled Tasks
  - Windows Services
  - Installed Programs
  - Windows Update History & Pending Updates
  - Pending Reboot Check
  - Event Logs
  - System Uptime, Hostname & Domain

- 📊 System Health Scoring
  - Performance Score
  - Security Score
  - Health Score
  - Overall System Grade

- 📄 Report Exporting
  - TXT
  - JSON
  - HTML
  - Markdown
  - CSV

- 🛠️ Tools & Utilities
  - Check for Updates (compares against the latest GitHub release)
  - Compare Two Saved Reports (diff)
  - Open Reports Folder
  - Scan History Log
  - Relaunch as Administrator
  - Admin privilege detection on startup

## Desktop App (v2.1.0+)

To launch the packaged desktop app, double-click [`Open Syscan App.cmd`](Open%20Syscan%20App.cmd) in the repository root. The app source and packaged build remain under `app/`.

A native Windows desktop app lives in [`app/`](app/) with two modes, switchable
from the sidebar:

- **Syscan CLI** — a dashboard with system health gauges, a live monitor (now
  with a Process Explorer table alongside the gauges), category pages for
  every diagnostic plus Disk S.M.A.R.T. health and a Critical/Error-only
  Quick Event Viewer, a Startup Programs manager with an Enable/Disable
  toggle, System Restore point listing/creation, report history with a
  one-click "Open" button, a Score Trend chart built from saved reports, and
  a report comparison tool.
- **Syscan SIEM** — a local-first, OSINT-leaning SIEM/XDR layer with a
  Wazuh-inspired UI, given an Exabeam-style visual pass (left accent bar on
  the active nav item, top accent line on panels/stat tiles, bold gradient
  stat numbers) — a collapsible, grouped Operations/Threat Intelligence/
  Management nav, a SOC-style dashboard with an animated Signal Flow funnel
  widget and charts, filterable Threat Hunting tables that hide
  Informational/Low noise by default, a global search bar across Logs/
  Alerts/Cases, and a MITRE ATT&CK tactics view. **Alerts and Cases** are
  Defender/Sentinel-style: a dense, filterable table whose rows open a
  slide-in side panel (quick triage for an alert, quick-preview with an
  "Open Full Case" button for a case) instead of navigating away. Logs flow
  into alerts (with user-defined **Detection Rules**, not just a fixed
  per-source severity mapping), near-duplicate alerts are automatically
  correlated/deduped, alerts escalate into cases/incidents with local
  analyst assignment, attachable **Case Playbooks** (Phishing Response,
  Malware Containment, Account Compromise — live, tickable Containment/
  Eradication/Recovery checklists), and a user-configurable auto-retention
  policy (30 days by default), with desktop + email + **Discord webhook**
  alert notifications above a configurable severity threshold. A dedicated
  **Honey Nest** page covers canary-token inventory, trigger history, and a
  small topology view. Backed by an encrypted local credential vault for
  Canary Tokens (with an optional alert webhook), Firebase/Firestore/
  Identity, Google Cloud Logging, Vercel, email notifications via Resend or
  Gmail/Outlook SMTP, **Discord** (outbound webhook alerts), **Steam/
  Anti-Cheat** (ban-status polling), **Email (IMAP)** (a dependency-free
  inbox watcher), and **Superwall** (paste-to-ingest, since it can't host a
  public webhook endpoint) — all summarized in a connections status table,
  with a one-click **.env export** of every saved credential —
  **OSINT lookup tools** (VirusTotal, AbuseIPDB, URLScan.io, APIVoid,
  HaveIBeenPwned, WHOIS/RDAP, QR tools, site screenshots, CyberCheck360,
  TinEye/Browserling) run inline from a case's detail page rather than as a
  standalone tab, and a **Public Threat Intel** page (free, fully keyless
  feeds — CISA KEV, The Hacker News, GDELT geopolitical news — grouped into
  categorized sections, with The Hacker News sourced from
  `thehackernews.com`,
  auto-fetched on open, each article readable via a
  collapsible in-app side drawer instead of a separate window). Cases can
  generate a Syscan-branded **Security Incident Report PDF** on demand, and
  one is saved automatically the moment a case's status is set to Closed.
  Saved reports live under `reports/<cli|siem>/` (one subfolder per app) so
  CLI diagnostics and SIEM
  reports never get mixed together, with each filename carrying its title
  and the generation date/hour. A floating, Nova-style **Syscan AI
  Assistant** is available in CLI, SIEM and ATTK (bring your own key — Claude
  or an OpenAI-compatible endpoint). It maintains a separate conversation
  per app and receives the active app/page names as context. It does not read
  page data or take app actions automatically. The SIEM navigation includes
  an AI Roadmap page with 50
  searchable, AI-generated feature ideas.
- **Syscan ATTK** — not built yet (AI red-teaming, Picus-style); a single
  placeholder page exists so the product already reads as three apps.

Syscan CLI is themed green; Syscan SIEM teal/indigo; Syscan ATTK red — each
with its own logo (a shared ribbon "S" mark) in the sidebar, as the window
icon, and now as the packaged app's actual taskbar icon too. A twinkling
canvas starfield (galaxy/outer-space themed, zero dependencies) sits behind
the whole app in every mode.

Packaged as a standalone folder at
`app/dist/Syscan - SIAT, SIEM and AI Pentesting Tool-win32-x64/` (a plain
`.exe`, no installer). Run `app/scripts/create-shortcuts.ps1` to create
matching Desktop and Start Menu shortcuts. See
[`app/README.md`](app/README.md) for how to run it, rebuild it after a code
change, pin it to the taskbar, or run it in development mode instead.

## Command-Line Usage

Syscan can also run non-interactively for scripting or automation:

```
syscan.bat <option>
```

Available options: `os`, `cpu`, `ram`, `gpu`, `storage`, `diskhealth`, `drivers`,
`processes`, `topprocesses`, `network`, `ports`, `connections`, `wifi`, `startup`,
`schedtasks`, `services`, `programs`, `updates`, `pendingreboot`, `uptime`, `users`,
`firewall`, `defender`, `antivirus`, `battery`, `score`, `events`, `temp`, `full`

Running with no arguments launches the interactive menu.

## Why Syscan?

Syscan combines multiple built-in Windows diagnostic tools into a unified interface, making it easier to quickly assess system health, performance, security posture, and troubleshooting information without navigating numerous system utilities.

Built with pure Windows Batch scripting and PowerShell integration.
