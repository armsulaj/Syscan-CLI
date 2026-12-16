<img src="app/assets/Syscan_logo.png" width="160">

# Syscan
Syscan is a Windows diagnostic, monitoring, and local-first security 3-in-1 toolkit: Syscan CLI (a real-time performance monitoring tool, and local endpoint security), Syscan SIEM (a local-first SIEM/XDR layer with alerting, case management, and OSINT lookups, based on the most modern products out there), and Syscan ATTK (an upcoming AI red-teaming mode).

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
