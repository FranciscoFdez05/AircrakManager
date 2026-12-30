<p align="center">
	<a href="README.md"><img src="https://img.shields.io/badge/Espa%C3%B1ol-30363D?style=for-the-badge" alt="Leer en español" /></a>
	<a href="README.en.md"><img src="https://img.shields.io/badge/English-238636?style=for-the-badge" alt="English (current language)" /></a>
</p>

<h1 align="center">AircrackManager</h1>

<p align="center">
	<a href="https://github.com/FranciscoFdez05/AircrakManager/releases/latest"><img src="https://img.shields.io/badge/version-1.1.0-3DDC97" alt="Version 1.1.0" /></a>
	<img src="https://img.shields.io/github/actions/workflow/status/FranciscoFdez05/AircrakManager/ci.yml?branch=main&label=CI&logo=github" alt="CI status" />
	<a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-blue" alt="GPL-3.0 license" /></a>
</p>

<p align="center">
	<img src="https://img.shields.io/badge/Linux-required-E95420" alt="Linux required" />
	<img src="https://img.shields.io/badge/Python-3.9%20%7C%203.10%20%7C%203.11%20%7C%203.12-3776AB" alt="Python 3.9 to 3.12" />
	<img src="https://img.shields.io/badge/aircrack--ng-suite-1D2951" alt="aircrack-ng suite" />
</p>

AircrackManager is an interactive console manager for auditing WiFi networks on
Linux. It wraps the `aircrack-ng` suite and the system tools (`iw`, `ip`, and
depending on the attack `hostapd`, `reaver`, `hashcat`...) in a single menu that
covers the whole audit workflow: enabling monitor mode, exploring networks,
capturing handshakes, running attacks, cracking captures and also detecting
attacks against your own network. It is aimed at pentesters, security students
and administrators auditing their own infrastructure.

> [!WARNING]
> Use it only for authorized audits and educational purposes, on networks you
> own or have explicit written permission to test. Unauthorized use of these
> techniques may be illegal. The Evil Twin, deauth, DoS and stress options are
> disruptive: never launch them without express authorization.

> [!NOTE]
> AircrackManager is an independent project. It is not an official product of
> Aircrack-ng nor is it endorsed by that project.

## 📸 Preview

The main menu groups every audit phase into two columns, with the live status of
the interface, monitor mode and the selected target:

<p align="center">
	<img src="assets/menu-en.png" alt="AircrackManager main menu" width="820" />
</p>

> [!NOTE]
> The UI ships with partial English translation, so the screenshot shows some
> options still in Spanish. Set `AIRCRACK_LANG=en` to use it.

## ✨ Features ✨

- **Interactive console menu** over `aircrack-ng`, `iw` and `ip`, with a live
  status for the interface, monitor mode and the selected target.
- **Monitor mode** that can be enabled and disabled, with optional MAC
  randomization (`macchanger`).
- **Reconnaissance:** network exploration with OUI vendor and band
  (2.4 / 5 GHz), listing of associated clients and scanning of WPS-enabled
  networks (`wash`).
- **Live recon map:** an interactive graph of networks and clients that updates
  in the browser as they appear, served on `127.0.0.1`, with a passive or
  advanced mode (reveals hidden networks by forcing reassociation).
- **WPA/WPA2 handshake capture** (airodump + deauth) with **real validation** of
  the capture combining `cowpatty`, `tshark` and `aircrack-ng`.
- **Clientless PMKID attack** (`hcxdumptool` → hashcat 22000 format).
- **Deauthentication**, either broadcast or targeted at a specific client.
- **WPS attacks:** Pixie-Dust and PIN bruteforce (`reaver`, `bully`).
- **Guided WEP suite:** ARP replay, chopchop, fragmentation, caffe-latte and hirte.
- **Evil Twin / rogue AP** with a template-based captive portal or NAT mode.
- **WPA-Enterprise / EAP audit** with a fake RADIUS (`hostapd-wpe`, `asleap`).
- **WPA3 / SAE robustness audit:** mode classification, PMF verdict, transition
  mode downgrade, SAE exchange capture, SAE commit DoS and Dragonblood info.
- **Automated attacks:** full chains for handshake + crack, PMKID + crack, Evil
  Twin and ARP MITM.
- **ARP spoofing / MITM** on the local network (*managed* mode).
- **Capture cracking** on CPU (`aircrack-ng`) or GPU (`hashcat`, 22000 format),
  with resumable sessions (`--restore`).
- **Geolocated wardriving** with export to WiGLE CSV (GPS via `gpsd`).
- **Probe request harvesting** to rebuild the PNL of nearby clients (passive).
- **Defensive plugins:** rogue AP / Evil Twin detector and deauth flood detector
  (they only observe, they do not attack).
- **Utilities:** stress testing (`mdk4`), capture manager, audit report,
  hardening recommendations, dependency panel, injection test, environment
  precheck, `git pull` updater and a JSON session summary.
- **Spanish and English interface** (`AIRCRACK_LANG=en`, partial menu
  translation).

## 🖥 Requirements

### To run it

- **Linux** with a WiFi card that supports **monitor mode** (and injection for
  the active attacks). The tool does not start on other systems.
- **Python 3.9 or later** (standard library only; no PyPI dependencies).
- A **graphical terminal emulator** for the external scan and attack windows:
  `gnome-terminal`, `mate-terminal`, `xfce4-terminal`, `konsole`, `xterm` or any
  `x-terminal-emulator`.
- For the **Evil Twin** with simultaneous deauth and for the **WPA3 downgrade**,
  **two** WiFi interfaces are recommended (one in AP mode, one in monitor); the
  NAT-mode Evil Twin also needs an interface with internet access.

**Essential tools** (base workflow: monitor, scan and handshake). Without them
the main functionality does not start:

```bash
sudo apt install aircrack-ng iw iproute2
```

| Tool | apt package | What it is used for |
|------|-------------|---------------------|
| `airodump-ng` | `aircrack-ng` | Network scanning and traffic/handshake capture |
| `aireplay-ng` | `aircrack-ng` | Deauthentication and packet injection |
| `aircrack-ng` | `aircrack-ng` | WEP/WPA key cracking on CPU |
| `packetforge-ng` | `aircrack-ng` | WEP: forge ARP packets from the keystream |
| `iw` | `iw` | Wireless interface management (monitor mode) |
| `ip` | `iproute2` | Interface and routing management |

**Optional tools.** Each attack warns if its own tool is missing; install only
the ones you will use. Menu option **24** shows the status of all of them:

```bash
sudo apt install reaver bully hcxdumptool hcxtools hashcat \
                 hostapd dnsmasq hostapd-wpe asleap \
                 mdk4 macchanger dsniff tshark cowpatty \
                 gpsd-clients ieee-data
```

| Category | Tool | apt package | What it is used for |
|----------|------|-------------|---------------------|
| WPS | `wash` | `reaver` | Scanning of WPS-enabled networks |
| WPS | `reaver` | `reaver` | WPS attack: Pixie-Dust and PIN bruteforce |
| WPS | `bully` | `bully` | Alternative WPS attack to reaver |
| PMKID | `hcxdumptool` | `hcxdumptool` | PMKID capture with no connected clients |
| PMKID | `hcxpcapngtool` | `hcxtools` | Convert the capture to hashcat 22000 format |
| Cracking | `hashcat` | `hashcat` | GPU cracking (22000 format) |
| Evil Twin | `hostapd` | `hostapd` | Bring up the fake (twin) AP |
| Evil Twin | `dnsmasq` | `dnsmasq` | DHCP/DNS server for the captive portal |
| Enterprise | `hostapd-wpe` | `hostapd-wpe` | Fake RADIUS and EAP credential capture |
| Enterprise | `asleap` | `asleap` | Crack captured MSCHAPv2 (alternative) |
| WPA3 | `tshark` | `tshark` | PMF/MFP in beacons, handshake EAPOL and deauth flood |
| WPA3 | `dragondrain` | *(compile)* | SAE commit flood DoS (not packaged) |
| Validation | `cowpatty` | `cowpatty` | Verify the captured handshake is complete (option 8) |
| Stress | `mdk4` | `mdk4` | Stress and resilience testing (beacon/DoS) |
| LAN MITM | `arpspoof` | `dsniff` | ARP spoofing / MITM on the local network (managed) |
| Anonymity | `macchanger` | `macchanger` | Randomize the interface MAC |
| Wardriving | `gpspipe` | `gpsd-clients` | GPS position (gpsd) to geolocate the scan (option 30) |
| Vendor | *(OUI file)* | `ieee-data` | Show each MAC's vendor by its OUI |

- **OUI / vendor:** the `ieee-data` file is enough; if it is missing,
  `sudo airodump-ng-oui-update` also generates it. Without it, the vendor column
  stays empty and everything else works the same.
- **`dragondrain`** (WPA3 SAE DoS) is not packaged: you have to compile
  [`vanhoefm/dragondrain-and-time`](https://github.com/vanhoefm/dragondrain-and-time).
  If it is missing, the option uses `mdk4` as a clearly labeled approximation.

### To develop it

- `pytest`, `ruff` and `mypy`, pinned in
  [requirements-dev.txt](requirements-dev.txt). They are not needed to run the
  tool.

## 📦 Installation guide ⚙

There are no installers or published packages: the tool runs from a clone of the
repository.

1. Clone the repository:

   ```bash
   git clone https://github.com/FranciscoFdez05/AircrakManager.git
   cd AircrakManager
   ```

2. Install the system tools (see [Requirements](#-requirements)):

   ```bash
   sudo apt install aircrack-ng iw iproute2
   ```

3. Run the tool (it requests `sudo` automatically if it does not have it):

   ```bash
   sudo python3 AircrackManager.py
   ```

To update to a later version, use menu **option 27** (`git pull --ff-only` after
checking there are no local changes) or run `git pull` manually.

## 📋 User guide 🕹

```bash
sudo python3 AircrackManager.py
```

The menu is grouped by audit phase. The network attack options require a target
(option 4) to be selected with monitor mode active.

**Interface and reconnaissance**

| Option | Action |
|--------|--------|
| 1 | Enable monitor mode (optionally randomize the MAC) |
| 2 | Disable monitor mode (back to *managed*) |
| 3 | Show networks in an external terminal (visual) |
| 4 | Explore networks and select a target (with OUI vendor and 2.4/5 GHz band) |
| 5 | Show the clients connected to the selected network (with OUI vendor) |
| 6 | Live recon map (interactive graph of networks and clients) |
| 7 | Scan WPS-enabled networks (`wash`) |

**Network attacks** (require a target)

| Option | Action |
|--------|--------|
| 8 | Capture a WPA/WPA2 handshake (airodump + deauth); validates the capture |
| 9 | Clientless PMKID attack (`hcxdumptool`) |
| 10 | Mass / broadcast deauthentication against the AP |
| 11 | WPS attack: Pixie-Dust / bruteforce (`reaver`, `bully`) |
| 12 | WEP suite: ARP replay, chopchop, fragmentation, caffe-latte, hirte |
| 13 | Evil Twin / rogue AP (template captive portal or NAT) |
| 14 | WPA-Enterprise / EAP audit (fake RADIUS with `hostapd-wpe`) |
| 15 | WPA3 / SAE audit: robustness testing |

**Client attack, LAN and automation**

| Option | Action |
|--------|--------|
| 16 | Deauthenticate a specific client of the network |
| 17 | ARP spoofing / MITM on the local network (*managed* mode) |
| 19 | Automated attacks: full chains |

**Captures and cracking**

| Option | Action |
|--------|--------|
| 18 | Crack a capture (`aircrack-ng` or `hashcat`) |
| 21 | Manage captures (list / delete / rename) |
| 22 | Analyze a capture and generate an audit report |

**Diagnostics, defense and management**

| Option | Action |
|--------|--------|
| 20 | Stress/resilience testing (`mdk4`) |
| 23 | Hardening recommendations for the target |
| 24 | System dependency status |
| 25 | Interface injection test (`aireplay-ng --test`) |
| 26 | Environment diagnostics / precheck |
| 27 | Check for updates / update (`git pull`) |
| 28 | View / stop the background attacks |
| 29 | Plugins menu (defensive) |
| 30 | Wardriving: geolocated scan and export to WiGLE CSV |
| 31 | Probe request harvesting (clients' PNL) |
| 32 | View the current session summary |
| 0 | Exit (offers to disable monitor mode) |

### First steps

1. Enable monitor mode (option **1**); randomize the MAC if you need to.
2. Explore the networks and select a target (option **4**).
3. Launch the appropriate attack (handshake, PMKID, WPS...).
4. Crack the resulting capture (option **18**) with the bundled dictionary or
   the one you point to.
5. Review the session summary (option **32**) for the report.

### Automated attacks (option 19)

They chain a full workflow with minimal intervention, reusing the earlier
modules:

- **Auto WPA/WPA2 handshake + crack:** capture with continuous deauth, detect the
  handshake and crack it with the bundled dictionary.
- **Auto PMKID + crack:** clientless capture, conversion to 22000 format and
  cracking with hashcat.
- **Automated Evil Twin:** continuous deauth of the real network while the twin
  AP with a captive portal is brought up.
- **Automated ARP MITM:** enables `ip_forward` and sets up the bidirectional ARP
  poisoning target ↔ gateway in one step.

The first three require a target and monitor mode; the ARP MITM works in
*managed* mode. All are disruptive.

### WPA3 / SAE audit (option 15)

WPA3 is not cracked offline by dictionary like WPA2, so these tests measure
robustness instead of recovering the passphrase:

- **Analyze target:** classifies the mode (pure SAE, WPA2/WPA3 transition,
  Enterprise) and explains the real surface.
- **Deauth resistance (PMF):** reads the beacon with `tshark` to give an
  objective verdict (PMF required / supported / absent) and launches a
  continuous deauth to confirm it (managed from option 28).
- **Transition-mode downgrade:** WPA2-only rogue AP with the same ESSID so a
  compatible client downgrades and hands over a crackable WPA2 handshake. Needs
  **two interfaces**.
- **SAE exchange capture:** for documentation and analysis.
- **SAE DoS:** SAE commit flood with `dragondrain` (CVE-2019-9495); if it is
  missing, uses `mdk4` as a labeled approximation (managed from option 28).
- **Dragonblood:** information about the side channels (CVE-2019-9494/9496),
  already patched in modern implementations; it does not run the attack.

### Handshake validation and cracking sessions

- The handshake capture (option 8) does not trust the `airodump-ng` counter
  alone: it validates the capture combining `cowpatty -c` (complete handshake),
  `tshark` (4-way EAPOL messages) and `aircrack-ng`, and gives a verdict with the
  most reliable source available.
- GPU cracking (option 18 → hashcat) launches each attack with a deterministic
  **session** name and can **resume** it with `--restore`, on top of the
  dictionary, rules and mask modes.

### Wardriving and probe harvesting

- **Option 30 (wardriving):** captures networks passively and, if a GPS is
  available via `gpsd` (`gpspipe`), tags each network with its coordinates. It
  exports to `captures/wardriving_*.wigle.csv` in `WigleWifi-1.4` format, which
  [wigle.net](https://wigle.net) and Kismet accept directly. Without GPS the CSV
  is still generated as an inventory, with blank coordinates.
- **Option 31 (probe requests / PNL):** passively listens to the probes nearby
  clients emit and rebuilds their *Preferred Network List*. It saves
  `captures/probes.csv` and `captures/probes.json`.

### Defensive plugins (option 29)

Besides the sample capture inventory:

- **Rogue AP / Evil Twin detector:** flags ESSIDs that appear with several
  BSSIDs, vendors (OUI) or inconsistent ciphers. If a target is selected, its
  BSSID is treated as legitimate and any impersonation is marked as an alert.
- **Deauth flood detector:** listens to deauthentication frames with `tshark`
  and warns of sustained bursts (the pattern of a deauth or DoS attack).

Neither attacks: they only observe the air. You can add your own by dropping a
`.py` in `plugins/` with a `PLUGIN` dict and a `run(context)` function.

### Language

The interface is in Spanish by default. Switch to English by exporting
`AIRCRACK_LANG=en` before launching (partial menu translation; untranslated
strings fall back to Spanish).

### Limitations and common issues

- **Linux only:** the tool does not start on other systems.
- **Needs root:** it re-executes itself with `sudo` automatically.
- **Without a graphical environment** (`DISPLAY`/`WAYLAND`), scans run in
  headless/timed mode; use option **26** to diagnose it.
- **Card without monitor mode or injection:** use option **25** to test
  injection before an active attack.

### Documentation

- [Full documentation](DOCUMENTATION.en.md)
- [Changelog](CHANGELOG.md)

## 🤝 Contributing 🤝

1. Fork the repository and create a branch for your change.
2. Install the development dependencies and pass the checks before opening the
   Pull Request:

   ```bash
   pip install -r requirements-dev.txt
   ruff check .      # linter
   mypy              # types (new modules; see pyproject.toml)
   pytest            # tests
   ```

   The tests cover the deterministic parts (validators, security scoring and
   classification, CSV parsing, OUI, recon map graph, hidden SSID, WPA3,
   wardriving, probes, session...), without touching hardware or network.
3. CI ([GitHub Actions](.github/workflows/ci.yml)) repeats `ruff`, `mypy` and
   `pytest` on Python 3.9–3.12 on every push and pull request.

**Releasing a version:** push `main`, update `__version__` in
[AircrackManager.py](AircrackManager.py) and the [CHANGELOG](CHANGELOG.md) entry,
and create a `vX.Y.Z` tag. The [release.yml](.github/workflows/release.yml)
workflow validates that the tag matches `__version__`, extracts the notes from
the CHANGELOG and creates the release as a draft to review and publish by hand.

## 📜 License

This project is distributed under the **GNU General Public License v3.0**. The
full text is in the [LICENSE](LICENSE) file.

© 2026 FranciscoFdez05

This program is free software: you can redistribute it and/or modify it under the
terms of the GPL v3 published by the Free Software Foundation. It is distributed
in the hope that it will be useful, but **WITHOUT ANY WARRANTY**; without even the
implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

AircrackManager invokes third-party tools (`aircrack-ng`, `hostapd`, `reaver`,
`hashcat`...), each with its own license; this tool neither bundles nor
redistributes them.

---

<p align="center">Developed with ❤ by <a href="https://github.com/FranciscoFdez05">Francisco</a></p>
