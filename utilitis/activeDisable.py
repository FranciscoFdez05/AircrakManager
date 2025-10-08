#!/usr/bin/env python3

import subprocess
from pathlib import Path
from config.logEvent import logEvent  # Logger centralizado

# Archivo de estado persistente: config/monitorIface.txt
stateFile = Path(__file__).resolve().parent.parent / "config" / "monitorIface.txt"

# ------------------ utilidades ------------------

def saveMonitorIface(ifaceName):
    stateFile.parent.mkdir(parents=True, exist_ok=True)
    stateFile.write_text(ifaceName)

def loadMonitorIface():
    return stateFile.read_text().strip() if stateFile.exists() else None

# -------------------- núcleo --------------------

def getMonitorIfaces():
    # Devuelve lista [(iface, tipo)] a partir de "iw dev"
    res = subprocess.run(["iw", "dev"], capture_output=True, text=True)
    if res.returncode != 0:
        logEvent(f"iw dev fallo returnCode={res.returncode}")
        return []
    ifaces, currentIface = [], None
    for raw in res.stdout.splitlines():
        line = raw.strip()
        if line.startswith("Interface"):
            currentIface = line.split()[1]
        elif line.startswith("type") and currentIface:
            ifaceType = line.split()[1]
            ifaces.append((currentIface, ifaceType))
            currentIface = None
    return ifaces

def isMonitorActive():
    return any(tipo == "monitor" for _, tipo in getMonitorIfaces())

def startMonitor():
    ifaces = getMonitorIfaces()
    if not ifaces:
        print("No se encontraron interfaces.")
        logEvent("sin interfaces detectadas en startMonitor")
        return

    print("Interfaces disponibles:")
    for i, (iface, tipo) in enumerate(ifaces):
        print(f"[{i}] {iface} ({tipo})")

    sel = input("Selecciona interfaz para activar monitor (número): ").strip()
    if not sel.isdigit():
        print("Selección inválida")
        logEvent(f"seleccion invalida startMonitor sel='{sel}'")
        return
    idx = int(sel)
    if idx < 0 or idx >= len(ifaces):
        print("Selección inválida")
        logEvent(f"indice fuera de rango startMonitor idx={idx}")
        return

    ifaceName = ifaces[idx][0]
    subprocess.run(["sudo", "ip", "link", "set", ifaceName, "down"])
    setType = subprocess.run(["sudo", "iw", "dev", ifaceName, "set", "type", "monitor"], capture_output=True, text=True)
    if setType.returncode != 0:
        logEvent(f"fallo activar monitor iface={ifaceName} stderr={setType.stderr.strip() or 'n/a'}")
        print(f"Fallo al poner en monitor: {setType.stderr.strip() or 'error desconocido'}")
        subprocess.run(["sudo", "ip", "link", "set", ifaceName, "up"])
        return

    subprocess.run(["sudo", "ip", "link", "set", ifaceName, "up"])
    saveMonitorIface(ifaceName)
    logEvent(f"monitor activado iface={ifaceName}")
    print(f"{ifaceName} ahora está en modo monitor.")

def stopMonitor():
    savedIface = loadMonitorIface()
    ifaces = getMonitorIfaces()
    monitorIfaces = [iface for iface, tipo in ifaces if tipo == "monitor"]

    if not monitorIfaces:
        print("No hay interfaces en modo monitor.")
        logEvent("stopMonitor sin interfaces en monitor")
        return

    if savedIface in monitorIfaces:
        targetIface = savedIface
    elif len(monitorIfaces) == 1:
        targetIface = monitorIfaces[0]
    else:
        print("Interfaces en modo monitor:")
        for i, name in enumerate(monitorIfaces):
            print(f"[{i}] {name}")
        sel = input("Selecciona interfaz para devolver a managed (número): ").strip()
        if not sel.isdigit():
            print("Selección inválida")
            logEvent(f"seleccion invalida stopMonitor sel='{sel}'")
            return
        idx = int(sel)
        if idx < 0 or idx >= len(monitorIfaces):
            print("Selección inválida")
            logEvent(f"indice fuera de rango stopMonitor idx={idx}")
            return
        targetIface = monitorIfaces[idx]

    subprocess.run(["sudo", "ip", "link", "set", targetIface, "down"])
    setType = subprocess.run(["sudo", "iw", "dev", targetIface, "set", "type", "managed"], capture_output=True, text=True)
    if setType.returncode != 0:
        logEvent(f"fallo desactivar monitor iface={targetIface} stderr={setType.stderr.strip() or 'n/a'}")
        print(f"Fallo al devolver a managed: {setType.stderr.strip() or 'error desconocido'}")
        subprocess.run(["sudo", "ip", "link", "set", targetIface, "up"])
        return

    subprocess.run(["sudo", "ip", "link", "set", targetIface, "up"])
    if savedIface == targetIface and stateFile.exists():
        stateFile.unlink()
    logEvent(f"monitor desactivado iface={targetIface}")
    print(f"{targetIface} ahora está en modo managed.")
