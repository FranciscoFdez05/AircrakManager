#!/usr/bin/env python3
import os
import csv
import time
from pathlib import Path
from utilitis.activeDisable import loadMonitorIface
from utilitis.terminal import launchInTerminal
from utilitis.common import RED, RESET

tempClients = "/tmp/clients_scan"


def scanClients(target):
    """Escanea los clientes de la red objetivo.

    Lanza airodump-ng filtrado por BSSID/canal, espera a que el usuario
    detenga el escaneo y devuelve la lista de clientes detectados
    (cada uno: mac, pwr, packets). Devuelve None si algo falla.
    """
    if not target:
        print("No hay red seleccionada.")
        return None

    for f in Path("/tmp").glob("clients_scan*"):
        try:
            os.remove(f)
        except Exception:
            pass

    iface = loadMonitorIface()
    if not iface:
        print("No hay interfaz en modo monitor.")
        return None

    bssid = target["bssid"]
    channel = target["ch"]

    process = launchInTerminal(
        "Mostrar usuarios",
        (
            f"airodump-ng --bssid {bssid} "
            f"--channel {channel} "
            f"--write {tempClients} "
            f"--output-format csv {iface}"
        ),
    )
    if not process:
        return None

    input("Pulsa ENTER para detener el escaneo...")
    process.terminate()
    process.wait(timeout=3)
    time.sleep(1)

    csvFile = f"{tempClients}-01.csv"
    if not os.path.exists(csvFile):
        print("No se capturaron clientes.")
        return None

    clients = []

    with open(csvFile, "r", errors="ignore") as f:
        content = f.read()
        if "Station MAC" not in content:
            print("No hay estaciones detectadas.")
            return []

        stationPart = content.split("Station MAC")[1]
        reader = csv.reader(stationPart.splitlines())

        for row in reader:
            if len(row) >= 6 and row[0].strip():
                clients.append({
                    "mac": row[0].strip(),
                    "pwr": row[3].strip(),
                    "packets": row[4].strip()
                })

    return clients


def _printClients(target, clients):
    print(f"\nCLIENTES EN {target['essid']}")
    print(f"{'N.':<4} {'MAC':<20} {'PWR':<6} PAQUETES")
    print("-" * 50)
    for i, cl in enumerate(clients, 1):
        print(f"{i:<4} {cl['mac']:<20} {cl['pwr']:<6} {cl['packets']}")


def showClients(target):
    clients = scanClients(target)
    if clients is None:
        return
    if not clients:
        print("No se detectaron clientes activos.")
        return

    _printClients(target, clients)
    input("ENTER para volver...")


def selectClient(target):
    """Escanea y deja elegir un cliente; devuelve su MAC o None."""
    clients = scanClients(target)
    if clients is None:
        return None
    if not clients:
        print("No se detectaron clientes activos.")
        return None

    _printClients(target, clients)
    print("\n0. Cancelar")

    while True:
        sel = input("Selecciona el cliente objetivo: ").strip()
        if sel == "0":
            return None
        if not sel.isdigit() or not (1 <= int(sel) <= len(clients)):
            print(f"{RED}Seleccion invalida.{RESET}")
            continue
        return clients[int(sel) - 1]["mac"]
