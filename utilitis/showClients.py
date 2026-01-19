#!/usr/bin/env python3
import subprocess
import os
import csv
import time
from pathlib import Path
from utilitis.activeDisable import loadMonitorIface

tempClients = "/tmp/clients_scan"
terminalCandidates = [
    "x-terminal-emulator",
    "mate-terminal",
    "gnome-terminal",
    "xfce4-terminal"
]

def getTerminal():
    import shutil
    return next((t for t in terminalCandidates if shutil.which(t)), None)

def buildTerminalCmd(title, innerCmd):
    return (
        f"printf '\\033]0;{title}\\007'; "
        "printf '\\033[8;30;100t'; "
        f"{innerCmd}"
    )

def showClients(target):
    if not target:
        print("No hay red seleccionada.")
        return

    for f in Path("/tmp").glob("clients_scan*"):
        try:
            os.remove(f)
        except Exception:
            pass

    iface = loadMonitorIface()
    if not iface:
        print("No hay interfaz en modo monitor.")
        return

    terminal = getTerminal()
    if not terminal:
        print("No se encontró un terminal compatible.")
        return

    bssid = target["bssid"]
    channel = target["ch"]

    cmd = buildTerminalCmd(
        "Mostrar usuarios",
        (
            f"airodump-ng --bssid {bssid} "
            f"--channel {channel} "
            f"--write {tempClients} "
            f"--output-format csv {iface}"
        )
    )

    process = subprocess.Popen(
        [terminal, "-e", "bash", "-c", cmd],
        start_new_session=True
    )

    input("Pulsa ENTER para detener el escaneo...")
    process.terminate()
    process.wait(timeout=3)
    time.sleep(1)

    csvFile = f"{tempClients}-01.csv"
    if not os.path.exists(csvFile):
        print("No se capturaron clientes.")
        return

    clients = []

    with open(csvFile, "r", errors="ignore") as f:
        content = f.read()
        if "Station MAC" not in content:
            print("No hay estaciones detectadas.")
            return

        stationPart = content.split("Station MAC")[1]
        reader = csv.reader(stationPart.splitlines())

        for row in reader:
            if len(row) >= 6 and row[0].strip():
                clients.append({
                    "mac": row[0].strip(),
                    "pwr": row[3].strip(),
                    "packets": row[4].strip()
                })

    if not clients:
        print("No se detectaron clientes activos.")
        return

    print(f"\nCLIENTES EN {target['essid']}")
    print(f"{'N.':<4} {'MAC':<20} {'PWR':<6} PAQUETES")
    print("-" * 50)

    for i, cl in enumerate(clients, 1):
        print(f"{i:<4} {cl['mac']:<20} {cl['pwr']:<6} {cl['packets']}")

    input("ENTER para volver...")
