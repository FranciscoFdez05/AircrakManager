#!/usr/bin/env python3

import csv
import os
import signal
import subprocess
import tempfile
import time
from pathlib import Path

from utilitis.activeDisable import loadMonitorIface
from utilitis.common import (
    RED, RESET, announce, requireTools, terminalAvailable,
    isValidBssid, isValidChannel, isValidIface, macVendor, shQuote,
)
from utilitis.terminal import launchInTerminal


def _waitForFile(path: str, timeout: float = 6.0) -> bool:
    start = time.time()
    while (time.time() - start) < timeout:
        try:
            if os.path.exists(path) and os.path.getsize(path) > 0:
                return True
        except Exception:
            pass
        time.sleep(0.2)
    return False


def _hasGui() -> bool:
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def _runTimedClientDump(tempBase: str, iface: str, bssid: str, channel: str, seconds: int = 15):
    cmd = [
        "airodump-ng",
        "--write-interval",
        "1",
        "--bssid",
        bssid,
        "--channel",
        str(channel),
        "--write",
        tempBase,
        "--output-format",
        "csv",
        iface,
    ]
    announce(f"Escaneando clientes {seconds}s...", level="INFO", say=False)
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception as e:
        announce(f"No se pudo iniciar airodump-ng: {e}", level="ERROR")
        return

    try:
        for left in range(seconds, 0, -1):
            print(f"  ... {left:>2}s", end="\r", flush=True)
            time.sleep(1)
    except KeyboardInterrupt:
        pass

    try:
        proc.send_signal(signal.SIGINT)
    except Exception:
        try:
            proc.terminate()
        except Exception:
            pass

    try:
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _idx(header, name: str) -> int:
    name = name.lower()
    for i, col in enumerate(header):
        if col.strip().lower() == name:
            return i
    return -1


def _parseStations(csvFile: str):
    try:
        with open(csvFile, "r", errors="ignore") as f:
            rows = list(csv.reader(f))
    except Exception as e:
        announce(f"No se pudo leer el CSV: {e}", level="ERROR")
        return None

    stHeader = None
    stations = []

    for row in rows:
        if not row:
            continue

        first = (row[0] or "").strip().lower()
        if first == "station mac":
            stHeader = [c.strip() for c in row]
            continue

        if not stHeader:
            continue

        macIdx = _idx(stHeader, "station mac")
        pwrIdx = _idx(stHeader, "power")
        pkIdx = _idx(stHeader, "# packets")
        bssidIdx = _idx(stHeader, "bssid")
        if min(macIdx, pwrIdx, pkIdx, bssidIdx) < 0:
            continue
        if len(row) <= max(macIdx, pwrIdx, pkIdx, bssidIdx):
            continue

        mac = row[macIdx].strip()
        bssid = row[bssidIdx].strip()
        if not mac:
            continue
        if not bssid or bssid == "(not associated)":
            continue

        stations.append({
            "mac": mac,
            "pwr": row[pwrIdx].strip(),
            "packets": row[pkIdx].strip(),
            "vendor": macVendor(mac),
        })

    return stations


def scanClients(target):
    """Escanea los clientes de la red objetivo.

    Devuelve lista de clientes (mac, pwr, packets), [] si no hay estaciones,
    o None si hay un fallo.
    """
    if not target:
        announce("No hay red seleccionada.", level="WARN")
        return None

    if not requireTools("airodump-ng"):
        return None

    iface = loadMonitorIface()
    if not iface:
        announce("No hay interfaz en modo monitor.", level="WARN")
        return None

    tmpDir = tempfile.gettempdir()
    tempBase = os.path.join(tmpDir, "clients_scan")

    for f in Path(tmpDir).glob("clients_scan*"):
        try:
            os.remove(f)
        except Exception:
            pass

    bssid = target.get("bssid")
    channel = target.get("ch")
    if not bssid or not channel:
        announce("El objetivo no tiene BSSID/canal validos.", level="ERROR")
        return None
    # Validamos el formato antes de interpolar en el comando de airodump-ng.
    if not isValidIface(iface) or not isValidBssid(bssid) or not isValidChannel(channel):
        announce("Interfaz, BSSID o canal con formato no valido.", level="ERROR")
        return None

    proc = None
    if _hasGui() and terminalAvailable():
        cmd = (
            f"airodump-ng --bssid {bssid} "
            f"--channel {channel} "
            f"--write {shQuote(str(tempBase))} "
            f"--output-format csv {iface}"
        )
        proc = launchInTerminal("Mostrar usuarios", cmd, keepOpen=True)

    if proc:
        input("Pulsa ENTER para detener el escaneo...")
        try:
            proc.send_sigint()
        except Exception:
            proc.terminate()
        try:
            proc.wait(timeout=6)
        except Exception:
            pass
    else:
        raw = input("Tiempo de escaneo en segundos [15]: ").strip()
        seconds = int(raw) if raw.isdigit() and int(raw) > 0 else 15
        _runTimedClientDump(tempBase, iface, bssid, channel, seconds=seconds)

    csvFile = f"{tempBase}-01.csv"
    if not _waitForFile(csvFile):
        announce("No se capturaron clientes (CSV no generado).", level="WARN")
        return None

    stations = _parseStations(csvFile)
    if stations is None:
        return None
    return stations


def _printClients(target, clients):
    print(f"\nCLIENTES EN {target['essid']}")
    print(f"{'N.':<4} {'MAC':<20} {'FABRICANTE':<16} {'PWR':<6} PAQUETES")
    print("-" * 66)
    for i, cl in enumerate(clients, 1):
        vendor = macVendor(cl["mac"], maxLen=16) or "-"
        print(f"{i:<4} {cl['mac']:<20} {vendor:<16} {cl['pwr']:<6} {cl['packets']}")


def showClients(target):
    clients = scanClients(target)
    if clients is None:
        return
    if not clients:
        announce("No se detectaron clientes activos.", level="INFO", say=False)
        return

    _printClients(target, clients)
    input("ENTER para volver...")


def selectClient(target):
    """Escanea y deja elegir un cliente; devuelve su MAC o None."""
    clients = scanClients(target)
    if clients is None:
        return None
    if not clients:
        announce("No se detectaron clientes activos.", level="INFO", say=False)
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
