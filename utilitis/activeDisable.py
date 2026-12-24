#!/usr/bin/env python3

import subprocess
from pathlib import Path

from config.logEvent import logEvent
from utilitis.common import announce, requireTools, runCommand, toolInstalled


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
            timeout=15,
        )
        for line in (res.stdout or "").splitlines():
            if "New MAC" in line:
                print(f"    {line.strip()}")
        logEvent(f"MAC randomizada en {ifaceName}")
    except Exception as e:
        announce(f"Fallo al randomizar MAC: {e}", level="ERROR")


def saveMonitorIface(ifaceName: str):
    stateFile.parent.mkdir(parents=True, exist_ok=True)
    stateFile.write_text(ifaceName.strip(), encoding="utf-8")


def loadMonitorIface():
    """Devuelve la interfaz monitor registrada, o None si no hay o falla la lectura."""
    try:
        if not stateFile.exists():
            return None
        value = stateFile.read_text(encoding="utf-8").strip()
        return value or None
    except OSError:
        return None


def getMonitorIfaces():
    if not requireTools("iw"):
        return []

    res = runCommand(["iw", "dev"], timeout=10)
    if res is None:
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
    # Delega en el ejecutor central (common.runCommand) para no duplicar el
    # manejo de timeout y errores. Se conserva el nombre por compatibilidad
    # con los puntos de uso de este modulo.
    return runCommand(cmd)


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
