#!/usr/bin/env python3

import subprocess
from pathlib import Path
from config.logEvent import logEvent  # Logger centralizado

# Archivo de estado persistente: config/monitorIface.txt
stateFile = Path(__file__).resolve().parent.parent / "config" / "monitorIface.txt"

# Archivo donde guardamos la región previa (para restaurar)
regFile = Path(__file__).resolve().parent.parent / "config" / "regulatoryPrev.txt"

# ------------------ utilidades ------------------

def saveMonitorIface(ifaceName):
    stateFile.parent.mkdir(parents=True, exist_ok=True)
    stateFile.write_text(ifaceName)

def loadMonitorIface():
    return stateFile.read_text().strip() if stateFile.exists() else None

# ---- manejo de región/regulatory ----

def getCurrentReg():
    # Devuelve el country code actual (p. ej. "ES", "US") o None si no se detecta
    try:
        res = subprocess.run(["iw", "reg", "get"], capture_output=True, text=True, check=False)
        out = (res.stdout or "") + (res.stderr or "")
        for raw in out.splitlines():
            line = raw.strip()
            if line.lower().startswith("country "):
                parts = line.split()
                if len(parts) >= 2:
                    code = parts[1].split(":")[0].upper()
                    if len(code) == 2:
                        return code
        return None
    except Exception:
        return None

def setReg(countryCode):
    # Establece la región via `sudo iw reg set XX`
    try:
        subprocess.run(["sudo", "iw", "reg", "set", countryCode], check=True)
        return True
    except Exception as e:
        logEvent(f"setReg fallo country={countryCode} err={getattr(e,'stderr',None) or str(e)}")
        return False

def savePreviousReg(prev):
    # Guarda la región previa en disco
    try:
        regFile.parent.mkdir(parents=True, exist_ok=True)
        if prev:
            regFile.write_text(prev)
        elif regFile.exists():
            regFile.unlink()
    except Exception:
        pass

def restorePreviousReg():
    # Restaura la región desde archivo si existe
    if not regFile.exists():
        return False
    prev = regFile.read_text().strip()
    if not prev:
        return False
    ok = setReg(prev)
    if ok:
        try:
            regFile.unlink()
        except Exception:
            pass
        logEvent(f"region restaurada a {prev}")
    else:
        logEvent(f"no se pudo restaurar region a {prev}")
    return ok

# -------------------- núcleo --------------------

def getMonitorIfaces():
    # Devuelve lista [(iface, tipo)] a partir de 'iw dev'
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

    # Forzar región US guardando la previa
    currentReg = getCurrentReg()
    if currentReg != "US":
        savePreviousReg(currentReg)
        if setReg("US"):
            logEvent(f"region cambiada a US (previa={currentReg or 'desconocida'})")
        else:
            logEvent("no se pudo cambiar region a US")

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
        # Intento de restaurar región si quedó pendiente
        restorePreviousReg()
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

    # Restaurar región previa automáticamente si existe
    if restorePreviousReg():
        print("Región regulatoria restaurada.")
