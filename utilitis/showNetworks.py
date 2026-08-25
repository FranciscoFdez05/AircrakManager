#!/usr/bin/env python3
import os
import csv
import time
from pathlib import Path
from collections import Counter
from utilitis.activeDisable import loadMonitorIface
from utilitis.terminal import launchInTerminal

def showNetworks():
    iface = loadMonitorIface()
    if not iface:
        print("No hay interfaz en modo monitor.")
        return

    launchInTerminal(
        "Mostrar redes",
        f"airodump-ng {iface}",
        keepOpen=True,
    )

def exploreNetworks():
    iface = loadMonitorIface()
    if not iface:
        print("No hay interfaz en modo monitor.")
        return None

    outputBase = "/tmp/scan_result"

    for f in Path("/tmp").glob("scan_result*"):
        try:
            os.remove(f)
        except Exception:
            pass

    process = launchInTerminal(
        "Explorar redes",
        f"airodump-ng --write {outputBase} --output-format csv {iface}",
    )
    if not process:
        return None

    input("Pulsa ENTER cuando veas tu objetivo...")
    process.terminate()
    process.wait(timeout=3)
    time.sleep(1)

    csvFile = f"{outputBase}-01.csv"
    if not os.path.exists(csvFile):
        print("No se generó el CSV.")
        return None

    networks = []
    clientsCount = Counter()

    with open(csvFile, "r", errors="ignore") as f:
        content = f.read()
        parts = content.split("Station MAC")

        apLines = parts[0].splitlines()
        reader = csv.reader(apLines)
        startAp = False

        for row in reader:
            if not row or len(row) < 14:
                continue
            if "BSSID" in row[0]:
                startAp = True
                continue
            if startAp:
                networks.append({
                    "bssid": row[0].strip(),
                    "ch": row[3].strip(),
                    "pwr": row[8].strip(),
                    "essid": row[13].strip() or "(Red Oculta)"
                })

        if len(parts) > 1:
            clLines = parts[1].splitlines()
            reader = csv.reader(clLines)
            for row in reader:
                if len(row) > 5:
                    bssid = row[5].strip()
                    if bssid and bssid != "(not associated)":
                        clientsCount[bssid] += 1

    if not networks:
        print("No se encontraron redes.")
        return None

    print(f"\n{'N.':<4} {'BSSID':<20} {'CH':<4} {'PWR':<5} {'USERS':<6} ESSID")
    print("-" * 80)

    for i, net in enumerate(networks, 1):
        users = clientsCount[net["bssid"]]
        mark = "*" if users > 0 else " "
        print(f"{i:<2}{mark}  {net['bssid']:<20} {net['ch']:<4} {net['pwr']:<5} {users:<6} {net['essid']}")

    print("\n0. Volver al menú principal")

    while True:
        sel = input("Selecciona objetivo: ").strip()

        if sel == "0":
            print("Volviendo al menú principal...")
            time.sleep(1)
            return None

        if not sel.isdigit():
            print("Selección inválida. Debes introducir un número.")
            input("Pulsa ENTER para continuar...")
            continue

        selNum = int(sel)

        if selNum < 1 or selNum > len(networks):
            print("Objetivo fuera de rango.")
            input("Pulsa ENTER para continuar...")
            continue

        return networks[selNum - 1]
