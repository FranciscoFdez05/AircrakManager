#!/usr/bin/env python3

import shutil
import subprocess
from pathlib import Path

from config.logEvent import logEvent
from utilitis.common import announce, requireTools, toolInstalled


baseDir = Path(__file__).resolve().parent.parent
stateFile = baseDir / "config" / "monitorIface.txt"


def randomizeMac(ifaceName: str):
    """Asigna una MAC aleatoria a la interfaz (requiere macchanger)."""
    if not toolInstalled("macchanger"):
        announce("macchanger no esta instalado; se omite la randomizacion.", level="WARN")
        return
    try:
        res = subprocess.run(
            ["macchanger", "-r", ifaceName],
            capture_output=True,
            text=True,
        )
        for line in (res.stdout or "").splitlines():
            if "New MAC" in line:
                print(f"    {line.strip()}")
        logEvent(f"MAC randomizada en {ifaceName}")
    except Exception as e:
        announce(f"Fallo al randomizar MAC: {e}", level="ERROR")


def saveMonitorIface(ifaceName: str):
    stateFile.parent.mkdir(parents=True, exist_ok=True)
    stateFile.write_text(ifaceName)


def loadMonitorIface():
    return stateFile.read_text().strip() if stateFile.exists() else None


def getMonitorIfaces():
    if not requireTools("iw"):
        return []

    try:
        res = subprocess.run(["iw", "dev"], capture_output=True, text=True)
    except Exception as e:
        announce(f"No se pudo ejecutar iw dev: {e}", level="ERROR")
        return []

    ifaces = []
    currentIface = None

    for rawLine in (res.stdout or "").splitlines():
        line = rawLine.strip()
        if line.startswith("Interface"):
            parts = line.split()
            if len(parts) >= 2:
                currentIface = parts[1]
        elif line.startswith("type") and currentIface:
            parts = line.split()
            ifaceType = parts[1] if len(parts) >= 2 else "unknown"
            ifaces.append((currentIface, ifaceType))
            currentIface = None

    return ifaces


def isMonitorActive():
    iface = loadMonitorIface()
    if not iface:
        return False

    for name, ifaceType in getMonitorIfaces():
        if name == iface and ifaceType == "monitor":
            return True

    return False


def _runQuiet(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True)
    except Exception as e:
        announce(f"Fallo ejecutando {' '.join(cmd)}: {e}", level="ERROR")
        return None


def startMonitor():
    if not requireTools("iw", "ip"):
        return

    print("Selecciona una interfaz de red:")
    ifaces = getMonitorIfaces()
    if not ifaces:
        announce("No se detectaron interfaces.", level="ERROR")
        return

    for i, (iface, ifaceType) in enumerate(ifaces):
        print(f"[{i}] {iface} ({ifaceType})")

    sel = input("Selecciona interfaz (numero): ").strip()
    if not sel.isdigit() or int(sel) >= len(ifaces):
        announce("Seleccion invalida.", level="ERROR")
        return

    ifaceName = ifaces[int(sel)][0]

    _runQuiet(["ip", "link", "set", ifaceName, "down"])

    if toolInstalled("macchanger"):
        rnd = input("¿Randomizar la MAC de la interfaz? (s/n): ").strip().lower()
        if rnd in ("s", "y"):
            randomizeMac(ifaceName)

    _runQuiet(["iw", "dev", ifaceName, "set", "type", "monitor"])
    _runQuiet(["ip", "link", "set", ifaceName, "up"])

    saveMonitorIface(ifaceName)
    logEvent(f"Interfaz {ifaceName} activada en modo monitor")
    announce(f"{ifaceName} en modo monitor.", level="OK", say=False)


def stopMonitor():
    if not requireTools("iw", "ip"):
        return

    iface = loadMonitorIface()
    if not iface:
        announce("No hay interfaz registrada.", level="WARN")
        return

    _runQuiet(["ip", "link", "set", iface, "down"])
    _runQuiet(["iw", "dev", iface, "set", "type", "managed"])
    _runQuiet(["ip", "link", "set", iface, "up"])

    if stateFile.exists():
        try:
            stateFile.unlink()
        except Exception:
            pass

    logEvent(f"Interfaz {iface} devuelta a managed")
    announce(f"{iface} desactivado.", level="OK", say=False)
