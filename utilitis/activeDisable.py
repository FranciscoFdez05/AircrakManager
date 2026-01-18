#!/usr/bin/env python3
import subprocess
from pathlib import Path
from config.logEvent import logEvent

stateFile = Path(__file__).resolve().parent.parent / "config" / "monitorIface.txt"
regFile = Path(__file__).resolve().parent.parent / "config" / "regulatoryPrev.txt"

def saveMonitorIface(ifaceName):
    stateFile.parent.mkdir(parents=True, exist_ok=True)
    stateFile.write_text(ifaceName)

def loadMonitorIface():
    return stateFile.read_text().strip() if stateFile.exists() else None

def getMonitorIfaces():

    res = subprocess.run(["iw", "dev"], capture_output=True, text=True)
    ifaces, currentIface = [], None
    for raw in res.stdout.splitlines():
        line = raw.strip()
        if line.startswith("Interface"):
            currentIface = line.split()[1]
        elif line.startswith("type") and currentIface:
            ifaces.append((currentIface, line.split()[1]))
            currentIface = None
    return ifaces

def isMonitorActive():
    return any(tipo == "monitor" for _, tipo in getMonitorIfaces())

def startMonitor():
    print("Seleciona una interfaz de red:")
    ifaces = getMonitorIfaces()
    if not ifaces: return
    for i, (iface, tipo) in enumerate(ifaces):
        print(f"[{i}] {iface} ({tipo})")
    sel = input("Selecciona interfaz (número): ").strip()
    if not sel.isdigit() or int(sel) >= len(ifaces): return
    ifaceName = ifaces[int(sel)][0]
    
    subprocess.run(["ip", "link", "set", ifaceName, "down"])
    subprocess.run(["iw", "dev", ifaceName, "set", "type", "monitor"])
    subprocess.run(["ip", "link", "set", ifaceName, "up"])
    saveMonitorIface(ifaceName)
    print(f"{ifaceName} en modo monitor.")

def stopMonitor():
    iface = loadMonitorIface()
    if not iface: return
    subprocess.run(["ip", "link", "set", iface, "down"])
    subprocess.run(["iw", "dev", iface, "set", "type", "managed"])
    subprocess.run(["ip", "link", "set", iface, "up"])
    if stateFile.exists(): stateFile.unlink()
    print(f"{iface} desactivado.")