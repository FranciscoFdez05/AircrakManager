#!/usr/bin/env python3
import shutil
import subprocess
from pathlib import Path
from config.logEvent import logEvent

baseDir = Path(__file__).resolve().parent.parent
stateFile = baseDir / "config" / "monitorIface.txt"


def randomizeMac(ifaceName):
    """Asigna una MAC aleatoria a la interfaz (requiere macchanger). Debe
    llamarse con la interfaz caida (link down)."""
    if not shutil.which("macchanger"):
        print("[!] macchanger no esta instalado; se omite la randomizacion.")
        return
    res = subprocess.run(
        ["macchanger", "-r", ifaceName],
        capture_output=True, text=True,
    )
    for line in res.stdout.splitlines():
        if "New MAC" in line:
            print(f"    {line.strip()}")
    logEvent(f"MAC randomizada en {ifaceName}")

def saveMonitorIface(ifaceName):
    stateFile.parent.mkdir(parents=True, exist_ok=True)
    stateFile.write_text(ifaceName)

def loadMonitorIface():
    return stateFile.read_text().strip() if stateFile.exists() else None

def getMonitorIfaces():
    res = subprocess.run(["iw", "dev"], capture_output=True, text=True)
    ifaces = []
    currentIface = None

    for rawLine in res.stdout.splitlines():
        line = rawLine.strip()
        if line.startswith("Interface"):
            currentIface = line.split()[1]
        elif line.startswith("type") and currentIface:
            ifaces.append((currentIface, line.split()[1]))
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

def startMonitor():
    print("Selecciona una interfaz de red:")
    ifaces = getMonitorIfaces()
    if not ifaces:
        print("No se detectaron interfaces.")
        return

    for i, (iface, ifaceType) in enumerate(ifaces):
        print(f"[{i}] {iface} ({ifaceType})")

    sel = input("Selecciona interfaz (número): ").strip()
    if not sel.isdigit() or int(sel) >= len(ifaces):
        print("Selección inválida.")
        return

    ifaceName = ifaces[int(sel)][0]

    subprocess.run(["ip", "link", "set", ifaceName, "down"])

    if shutil.which("macchanger"):
        rnd = input("¿Randomizar la MAC de la interfaz? (s/n): ").strip().lower()
        if rnd in ("s", "y"):
            randomizeMac(ifaceName)

    subprocess.run(["iw", "dev", ifaceName, "set", "type", "monitor"])
    subprocess.run(["ip", "link", "set", ifaceName, "up"])

    saveMonitorIface(ifaceName)
    logEvent(f"Interfaz {ifaceName} activada en modo monitor")
    print(f"{ifaceName} en modo monitor.")

def stopMonitor():
    iface = loadMonitorIface()
    if not iface:
        print("No hay interfaz registrada.")
        return

    subprocess.run(["ip", "link", "set", iface, "down"])
    subprocess.run(["iw", "dev", iface, "set", "type", "managed"])
    subprocess.run(["ip", "link", "set", iface, "up"])

    if stateFile.exists():
        stateFile.unlink()

    logEvent(f"Interfaz {iface} devuelta a managed")
    print(f"{iface} desactivado.")
