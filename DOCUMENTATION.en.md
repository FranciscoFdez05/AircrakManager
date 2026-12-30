<p align="center">
	<a href="DOCUMENTACION.md"><img src="https://img.shields.io/badge/Espa%C3%B1ol-30363D?style=for-the-badge" alt="Leer en español" /></a>
	<a href="DOCUMENTATION.en.md"><img src="https://img.shields.io/badge/English-238636?style=for-the-badge" alt="English (current language)" /></a>
</p>

<h1 align="center">AircrackManager documentation</h1>

Technical documentation for the project. The [README](README.en.md) summarizes
what it is and how to use it; this document details how it is built, how each
part works, which configuration and data formats it handles, and how it is
tested and released.

## Table of contents

- [Architecture](#architecture)
- [Folder structure](#folder-structure)
- [The entry point](#the-entry-point)
- [Modules](#modules)
- [Configuration and state](#configuration-and-state)
- [Data formats](#data-formats)
- [Plugin system](#plugin-system)
- [Internationalization](#internationalization)
- [Execution safety](#execution-safety)
- [Testing](#testing)
- [Build and packaging](#build-and-packaging)
- [Releasing versions](#releasing-versions)

## Architecture

AircrackManager is a **console application, in pure Python (standard library
only)**, for Linux. There is no server, database or runtime PyPI dependency: the
real work is done by **system tools** (`aircrack-ng`, `iw`, `ip`, `hostapd`,
`reaver`, `hashcat`...), which the application orchestrates.

The design follows three ideas:

1. **A thin entry point.** [AircrackManager.py](AircrackManager.py) holds the
   menu loop and option dispatch; each action lives in its own module under
   [utilitis/](utilitis/). Adding an option means writing a module and invoking
   it from the matching `elif`.

2. **Separation between pure logic and effects.** The deterministic parts (CSV
   parsing, validators, security scoring, graph and CSV building, version
   comparison...) are pure functions, touching no disk, network or processes, so
   they can be tested without hardware. Each module isolates the single point
   that runs external tools into a concrete function (`verifyHandshake`,
   `readGpsFix`, `_liveScan`...).

3. **Robust execution.** The tool runs as root and launches commands in external
   terminals; it validates at the boundary every value that ends up in a command
   and escapes paths with `shlex.quote` (see [Execution safety](#execution-safety)).

The typical data flow: an `airodump-ng` scan writes a temporary CSV → a pure
parser turns it into lists of dictionaries (networks and stations) → that
structure feeds exploration, the map, wardriving, probe harvesting and defensive
detection.

## Folder structure

```
AircrackManager.py       Entry point: banner, two-column menu and dispatch
conftest.py              pytest configuration (adds the root to sys.path)
pyproject.toml           Metadata, packaging and ruff/mypy/pytest configuration
requirements.txt         Documents the SYSTEM dependencies (not PyPI ones)
requirements-dev.txt     pytest, ruff, mypy (development only)
utilitis/                One module per responsibility (see below)
config/
  logEvent.py            Event logging with rotation in config/monitorLog.txt
  monitorIface.txt       Saved monitor-mode interface (not versioned)
  monitorLog.txt         Event log (not versioned)
plugins/
  example_capture_inventory.py  Sample plugin (capture inventory)
  rogue_ap_detector.py          Defensive plugin: rogue AP / Evil Twin
  deauth_flood_detector.py      Defensive plugin: deauth flood
  portals/                      Captive-portal HTML templates (one per file)
captures/                Captures, reports and session summaries (not versioned)
wordlists/               Dictionaries (rockyou.txt; not versioned)
scripts/                 Auxiliary utilities
tests/                   pytest suite
.github/workflows/
  ci.yml                 Linter + types + tests on Python 3.9–3.12
  release.yml            Creates the draft release on pushing a vX.Y.Z tag
```

> **Note:** the package is named `utilitis` (not `utilities`); that is the real
> directory name and the import path. The remote repository is `AircrakManager`
> (without the second "c").

## The entry point

[AircrackManager.py](AircrackManager.py) defines `__version__` (the source of
truth for the version, which the release workflow validates) and a `main()` loop
that:

1. Checks the system is Linux (`osCheck`) and exits otherwise.
2. Requests root privileges by re-executing itself with `sudo` (`check_sudo`).
3. Runs a dependency check at startup (`startupDependencyCheck`).
4. Draws the banner and the two-column menu, centered and aligned to the real
   terminal width, and dispatches the chosen option.

Presentation helpers: `visibleLen` (measures width ignoring ANSI codes),
`menuOption` / `menuHeader` (line and header formatting) and `renderTwoColumns`
(two-column alignment). Numeric input is normalized, so `07` and `7` select the
same option. `requireTarget` checks that a target is selected and monitor mode is
active before the network attacks.

## Modules

### Shared core

| Module | Responsibility |
|--------|----------------|
| [common.py](utilitis/common.py) | ANSI colors, paths (`capturesPath`), dependency checks (`toolInstalled`, `requireTools`, panels), validators (`isValidMac`, `isValidChannel`, `isValidIface`), OUI vendor resolution (`macVendor`, `parseOuiFile`, `loadOuiDb`), `shQuote`, notices (`announce`) and optional TTS (`speak`). |
| [terminal.py](utilitis/terminal.py) | Terminal emulator detection and launching commands in external windows (`getTerminal`, `launchInTerminal`, `TerminalProcess`). |
| [session.py](utilitis/session.py) | JSON session summary (`SessionReport`, `record`, `buildSessionDocument`, `showSessionSummary`). |
| [jobs.py](utilitis/jobs.py) | Registry and control of background attacks launched in terminals (`JobsRepository`, `registerJob`, `activeJobsCount`, `jobsMenu`). |
| [i18n.py](utilitis/i18n.py) | Lightweight catalog translation (`t`, `setLanguage`). |
| [config/logEvent.py](config/logEvent.py) | Event logging with levels, optional console echo and log-file rotation. |

### Interface and reconnaissance

| Module | Responsibility |
|--------|----------------|
| [activeDisable.py](utilitis/activeDisable.py) | Monitor mode (`startMonitor`, `stopMonitor`, `isMonitorActive`), interface persistence and MAC randomization (`randomizeMac`). |
| [showNetworks.py](utilitis/showNetworks.py) | Network scan/exploration, band selection and airodump CSV parsing (`exploreNetworks`, `_parseAirodumpCsv`). |
| [showClients.py](utilitis/showClients.py) | Listing and selection of associated clients (`showClients`, `selectClient`, `_parseStations`). |
| [recon.py](utilitis/recon.py) | Recon map: single scan, self-contained force-directed graph (HTML/JS, no CDN) served on `127.0.0.1` and updated live (`reconMap`, `_liveScan`, `_parseReconCsv`). |
| [wifiSecurity.py](utilitis/wifiSecurity.py) | Security-mode classification of a network (`classifySecurity`, `SecurityProfile`). |
| [bands.py](utilitis/bands.py) | 2.4/5/6 GHz band classification by frequency or channel and airodump `--band` flag. |
| [hiddenSsid.py](utilitis/hiddenSsid.py) | Reveal hidden ESSIDs by forcing reassociation (`revealEssid`). |

### Attacks

| Module | Responsibility |
|--------|----------------|
| [attacks.py](utilitis/attacks.py) | Deauth (broadcast and per-client), handshake capture and PMKID. |
| [validate.py](utilitis/validate.py) | Real handshake validation combining cowpatty, tshark and aircrack-ng (`verifyHandshake`, `HandshakeReport`). |
| [wps.py](utilitis/wps.py) | WPS scanning (`wash`) and Pixie-Dust / bruteforce attacks (`reaver`, `bully`). |
| [wep.py](utilitis/wep.py) | Guided WEP suite: fake auth, ARP replay, chopchop, fragmentation and clientless attacks. |
| [eviltwin.py](utilitis/eviltwin.py) | Evil Twin / rogue AP with `hostapd` + `dnsmasq`, template captive portal or NAT. |
| [enterprise.py](utilitis/enterprise.py) | WPA-Enterprise / EAP audit with `hostapd-wpe` and cracking of the MSCHAPv2 hashes. |
| [wpa3.py](utilitis/wpa3.py) | WPA3/SAE robustness audit: analysis, PMF, downgrade, SAE capture, DoS and Dragonblood. |
| [arpspoof.py](utilitis/arpspoof.py) | ARP spoofing / MITM on the LAN (managed mode): bidirectional poisoning, one-way and subnet. |
| [autoattacks.py](utilitis/autoattacks.py) | Automated chains: handshake+crack, PMKID+crack, Evil Twin and ARP MITM. |
| [dos.py](utilitis/dos.py) | Stress/resilience testing with `mdk4`. |

### Captures, cracking and defense

| Module | Responsibility |
|--------|----------------|
| [crack.py](utilitis/crack.py) | CPU cracking (`aircrack-ng`) and GPU cracking (`hashcat`, 22000 format), with dictionary/rules/mask and resumable sessions. |
| [capturesMgr.py](utilitis/capturesMgr.py) | Manager for the `captures/` directory: list, delete and rename. |
| [auditReport.py](utilitis/auditReport.py) | Analysis of a capture (SHA-256 hash, handshake status, PMKID) and text report generation. |
| [hardening.py](utilitis/hardening.py) | Defensive recommendations based on the observed security profile. |
| [defense.py](utilitis/defense.py) | Defensive detection logic (rogue AP and deauth floods), kept separate so it can be tested. |
| [probes.py](utilitis/probes.py) | Probe request harvesting and PNL reconstruction (`aggregateProbes`, `clientPnl`, CSV/JSON export). |
| [wardriving.py](utilitis/wardriving.py) | Geolocated wardriving and export to WiGLE CSV (`buildWigleCsv`, `parseGpsdTpv`, `readGpsFix`). |

### Diagnostics and management

| Module | Responsibility |
|--------|----------------|
| [precheck.py](utilitis/precheck.py) | Environment diagnostics: OS, root, dependencies, GUI/terminal, monitor interface and write permissions. |
| [plugins.py](utilitis/plugins.py) | Plugin loader from `plugins/` (`discoverPlugins`, `pluginsMenu`). |
| [updater.py](utilitis/updater.py) | Version logic (`parseVersion`, `compareVersions`, `getRemoteVersion`) and update via `git pull --ff-only`. |

## Configuration and state

- **Language:** the `AIRCRACK_LANG` environment variable (`es` by default, `en`
  available). It can be changed at runtime with `i18n.setLanguage`.
- **Monitor-mode interface:** saved in `config/monitorIface.txt` (UTF-8). If the
  file cannot be read, `loadMonitorIface` returns "no interface" instead of
  propagating the exception.
- **Event log:** `config/monitorLog.txt`, with levels (`DEBUG`, `INFO`, `OK`,
  `WARN`, `ERROR`), optional console echo and rotation when it grows.
- **Captures and outputs:** everything goes to `captures/` (handshakes
  `.cap`/`.pcapng`, reports, `probes.csv`/`probes.json`,
  `wardriving_*.wigle.csv` and `session_*.json`).
- **Dictionaries:** `wordlists/`; `crack.py` prefers the bundled `rockyou.txt`
  and otherwise the usual paths of audit distributions.

`config/monitorIface.txt`, `config/monitorLog.txt`, `captures/` and the
dictionaries are excluded from version control (see [.gitignore](.gitignore)).

## Data formats

### Session summary (`captures/session_*.json`)

Produced by [session.py](utilitis/session.py). A stable, self-describing
document, rewritten whole on every milestone:

```json
{
  "schema": "aircrackmanager/session/1",
  "sessionId": "session_20261230_101500",
  "startedAt": "2026-12-30T10:15:00",
  "updatedAt": "2026-12-30T10:42:11",
  "durationSeconds": 1631,
  "eventCount": 2,
  "events": [
    { "at": "2026-12-30T10:16:03", "event": "target-selected",
      "essid": "MyNet", "bssid": "AA:BB:CC:DD:EE:FF", "channel": "6" }
  ]
}
```

### Inverse PNL (`captures/probes.json`)

Produced by [probes.py](utilitis/probes.py):

```json
{
  "schema": "aircrackmanager/probes/1",
  "byEssid": { "CafeWiFi": ["AA:BB:CC:11:22:33"] },
  "byClient": { "AA:BB:CC:11:22:33": ["CafeWiFi", "Home"] }
}
```

There is also a `probes.csv` with columns `essid,clientes,macs`.

### WiGLE CSV (`captures/wardriving_*.wigle.csv`)

`WigleWifi-1.4` format, accepted by [wigle.net](https://wigle.net) and Kismet.
One application header line, then the columns `MAC,SSID,AuthMode,FirstSeen,
Channel,RSSI,CurrentLatitude,CurrentLongitude,AltitudeMeters,AccuracyMeters,
Type`. Without GPS, the position columns stay blank.

### GPU hash

The PMKID and, optionally, the handshake are converted to the **hashcat 22000
format** (`hcxpcapngtool`) for cracking with `hashcat -m 22000`.

## Plugin system

The loader [plugins.py](utilitis/plugins.py) discovers every `.py` in `plugins/`
(ignoring those starting with `_`) that exposes:

- a `PLUGIN` dictionary with `name` and `description`;
- a `run(context: dict)` function.

The `context` each plugin receives includes `target` (the selected network),
`monitor_iface` and `captures_dir`. A plugin that fails does not block the menu.
The bundled plugins are **defensive**: they observe the air (rogue AP, deauth
floods) and do not attack. The detection logic lives in
[defense.py](utilitis/defense.py) so it can be tested without hardware.

## Internationalization

[i18n.py](utilitis/i18n.py) uses the Spanish strings as the canonical key:
`t("Activar modo monitor")` returns the Spanish string itself, and its
translation when the language is another. The `en` catalog is partially
populated; any missing string falls back to Spanish, so an incomplete
translation never breaks the interface.

## Execution safety

Because the tool runs as root and builds commands that run in external terminals
(`bash -c`), interpolating values from the scan (BSSID, channel, MAC) and paths:

- Scan values and the interface name are **validated at the boundary**
  (`isValidMac`, `isValidBssid`, `isValidChannel`, `isValidIface`) before use.
- Paths (captures, dictionaries, generated `dnsmasq`, `hostapd`, captive portal,
  WPA3/SAE capture and downgrade configs) are **escaped with `shlex.quote`**
  (`shQuote`).
- The ESSID is escaped when generating the recon map HTML to prevent HTML
  injection or breaking out of the `<script>`.

These measures prevent command injection when a value contains special shell
characters.

## Testing

The tests live in [tests/](tests/) and cover the deterministic parts, without
touching hardware or network:

```bash
pip install -r requirements-dev.txt
pytest
ruff check .
mypy
```

Covered areas: input validators, security scoring and classification, airodump
CSV parsing, OUI vendor resolution, recon map graph and HTML escaping, hidden
SSID reveal, WPA3 downgrade `hostapd.conf` generation, bands, hashcat cracking,
defense (rogue AP / deauth flood), i18n, log rotation, probes, session and
wardriving.

`mypy` is applied only to the already-typed new modules (see `files` in
[pyproject.toml](pyproject.toml)); the legacy code will be incorporated
gradually. [conftest.py](conftest.py) adds the project root to `sys.path` so the
tests import the modules directly.

## Build and packaging

There is no build step: the tool runs directly with `python3`.
[pyproject.toml](pyproject.toml) declares the metadata (`setuptools`), with no
runtime dependencies (`dependencies = []`), a `dev` extra for the development
tools and a console script `aircrackmanager = "AircrackManager:main"`. The
packaging version is kept in sync with `AircrackManager.__version__`.

## Releasing versions

1. Push `main` with the changes.
2. Update `__version__` in [AircrackManager.py](AircrackManager.py) and add the
   corresponding entry in [CHANGELOG.md](CHANGELOG.md).
3. Create and push a `vX.Y.Z` tag.
4. The [release.yml](.github/workflows/release.yml) workflow validates that the
   tag matches `__version__`, extracts the notes from the CHANGELOG and creates
   the release **as a draft** with the title `AircrackManager X.Y.Z` (without
   "v").
5. Review the draft and publish it by hand.

CI ([ci.yml](.github/workflows/ci.yml)) runs `ruff`, `mypy` and `pytest` on
Python 3.9–3.12 on every push and pull request.

---

<p align="center">Developed with ❤ by <a href="https://github.com/FranciscoFdez05">Francisco</a></p>
