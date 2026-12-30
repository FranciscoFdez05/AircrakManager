#!/usr/bin/env python3

import csv
import os
import signal
import subprocess
import tempfile
import time
from collections import Counter
from pathlib import Path

from utilitis.activeDisable import loadMonitorIface
from utilitis.bands import bandMenuOptions, bandScanFlag, channelToBand
from utilitis.common import announce, requireTools, terminalAvailable, isValidIface, macVendor, shQuote
from utilitis.terminal import launchInTerminal


def _askBand() -> str:
    """Pregunta la banda a escanear y devuelve el flag de airodump (o "").

    Un flag vacio deja el comportamiento por defecto de airodump-ng (2.4 GHz),
    de modo que quien no quiera elegir simplemente pulsa ENTER.
    """
    print("\nBanda a escanear:")
    for key, label in bandMenuOptions():
        print(f"  {key}. {label}")
    choice = input("Elige [2 = solo 2.4 GHz]: ").strip() or "2"
    flag = bandScanFlag(choice)
    if flag:
        return f" --band {flag}"
    return ""


def showNetworks():
    iface = loadMonitorIface()
    if not iface:
        announce("No hay interfaz en modo monitor.", level="WARN")
        return
    if not isValidIface(iface):
        announce(f"Nombre de interfaz no valido: {iface}", level="ERROR")
        return

    if not requireTools("airodump-ng"):
        return

    proc = launchInTerminal(
        "Mostrar redes",
        f"airodump-ng {iface}",
        keepOpen=True,
    )
    if proc:
        return

    # Fallback: sin terminal grafico, ejecutamos en la consola actual.
    announce(
        "No se pudo abrir terminal externo. Escaneando en esta consola (Ctrl+C para parar)...",
        level="WARN",
    )
    try:
        subprocess.run(["airodump-ng", iface])
    except KeyboardInterrupt:
        pass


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


def _runTimedAirodump(outputBase: str, iface: str, seconds: int = 15, band: str = ""):
    """Ejecuta airodump-ng durante N segundos sin terminal externo."""
    cmd = [
        "airodump-ng",
        "--write-interval",
        "1",
        "--write",
        outputBase,
        "--output-format",
        "csv",
    ]
    # band viene como " --band abg"; lo separamos en argumentos sueltos.
    cmd += band.split()
    cmd.append(iface)
    announce(f"Escaneando {seconds}s...", level="INFO", say=False)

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


def _signalKey(pwr) -> int:
    """Convierte el campo PWR de airodump-ng en una clave de orden por senal.

    airodump-ng reporta la potencia como un entero negativo en dBm (mas cercano
    a 0 = mejor senal) y usa '-1' cuando el driver no mide la potencia. Para
    ordenar de mayor a menor senal con reverse=True, los valores no medidos o no
    numericos se mandan al final devolviendo un valor muy bajo.

    Args:
        pwr: Valor del campo PWR tal cual sale del CSV (str, int o None).

    Returns:
        La potencia como entero para ordenar; -9999 si es '-1', vacio o no
        numerico (queda al final del listado).
    """
    text = str(pwr).strip()
    try:
        value = int(text)
    except (TypeError, ValueError):
        return -9999
    return value if value != -1 else -9999


def _parseAirodumpCsv(csvFile: str):
    networks = []
    clientsCount = Counter()

    try:
        with open(csvFile, "r", errors="ignore") as f:
            rows = list(csv.reader(f))
    except Exception as e:
        announce(f"No se pudo leer el CSV: {e}", level="ERROR")
        return [], Counter()

    # Partimos en secciones por la cabecera "Station MAC" (airodump-ng).
    section = "aps"
    apHeader = None
    stHeader = None

    for row in rows:
        if not row:
            continue

        first = (row[0] or "").strip().lower()
        if first == "station mac":
            section = "stations"
            stHeader = [c.strip() for c in row]
            continue

        if section == "aps":
            if first == "bssid":
                apHeader = [c.strip() for c in row]
                continue
            if not apHeader:
                continue

            bssidIdx = _idx(apHeader, "bssid")
            chIdx = _idx(apHeader, "channel")
            pwrIdx = _idx(apHeader, "power")
            essidIdx = _idx(apHeader, "essid")
            privacyIdx = _idx(apHeader, "privacy")
            cipherIdx = _idx(apHeader, "cipher")
            authIdx = _idx(apHeader, "authentication")
            if min(bssidIdx, chIdx, pwrIdx, essidIdx) < 0:
                continue
            if len(row) <= max(bssidIdx, chIdx, pwrIdx, essidIdx):
                continue

            bssid = row[bssidIdx].strip()
            if not bssid or bssid.lower() == "(not associated)":
                continue

            net = {
                "bssid": bssid,
                "ch": row[chIdx].strip(),
                "pwr": row[pwrIdx].strip(),
                "essid": row[essidIdx].strip() or "(Red Oculta)",
                "vendor": macVendor(bssid),
            }
            if privacyIdx >= 0 and len(row) > privacyIdx:
                net["privacy"] = row[privacyIdx].strip()
            if cipherIdx >= 0 and len(row) > cipherIdx:
                net["cipher"] = row[cipherIdx].strip()
            if authIdx >= 0 and len(row) > authIdx:
                net["auth"] = row[authIdx].strip()
            networks.append(net)

        else:
            if not stHeader:
                continue
            bssidIdx = _idx(stHeader, "bssid")
            if bssidIdx < 0 or len(row) <= bssidIdx:
                continue
            bssid = row[bssidIdx].strip()
            if bssid and bssid != "(not associated)":
                clientsCount[bssid] += 1

    # Filtramos redes sin BSSID valido (a veces salen lineas raras si el CSV esta a medias).
    networks = [n for n in networks if n.get("bssid")]
    return networks, clientsCount


def exploreNetworks():
    iface = loadMonitorIface()
    if not iface:
        announce("No hay interfaz en modo monitor.", level="WARN")
        return None
    if not isValidIface(iface):
        announce(f"Nombre de interfaz no valido: {iface}", level="ERROR")
        return None

    if not requireTools("airodump-ng"):
        return None

    tmpDir = tempfile.gettempdir()
    outputBase = os.path.join(tmpDir, "scan_result")

    for f in Path(tmpDir).glob("scan_result*"):
        try:
            os.remove(f)
        except Exception:
            pass

    band = _askBand()

    # Si hay GUI + terminal, usamos el modo "visual".
    proc = None
    if _hasGui() and terminalAvailable():
        cmd = f"airodump-ng --write {shQuote(str(outputBase))} --output-format csv{band} {iface}"
        proc = launchInTerminal("Explorar redes", cmd, keepOpen=True)

    if proc:
        input("Pulsa ENTER cuando veas tu objetivo...")
        # Preferimos SIGINT para que airodump cierre y escriba el CSV.
        try:
            proc.send_sigint()
        except Exception:
            proc.terminate()

        try:
            proc.wait(timeout=6)
        except Exception:
            try:
                proc.terminate()
            except Exception:
                pass
    else:
        # Modo robusto: escaneo por tiempo en segundo plano.
        raw = input("Tiempo de escaneo en segundos [15]: ").strip()
        seconds = int(raw) if raw.isdigit() and int(raw) > 0 else 15
        _runTimedAirodump(outputBase, iface, seconds=seconds, band=band)

    csvFile = f"{outputBase}-01.csv"
    if not _waitForFile(csvFile):
        announce("No se genero el CSV (airodump-ng).", level="ERROR")
        return None

    networks, clientsCount = _parseAirodumpCsv(csvFile)
    if not networks:
        announce("No se encontraron redes (o el CSV estaba vacio).", level="WARN")
        return None

    # Ordenamos por potencia de senal descendente: los objetivos mas cercanos
    # (mejor senal) aparecen primero y los de potencia desconocida al final.
    networks.sort(key=lambda n: _signalKey(n.get("pwr")), reverse=True)

    print(
        f"\n{'N.':<4} {'BSSID':<20} {'FABRICANTE':<16} {'CH':<4} {'BANDA':<10} {'PWR':<5} "
        f"{'USERS':<6} {'SEC':<18} ESSID"
    )
    print("-" * 104)

    for i, net in enumerate(networks, 1):
        users = clientsCount[net["bssid"]]
        mark = "*" if users > 0 else " "
        sec = (net.get("privacy") or "").strip()
        if net.get("cipher"):
            sec = (sec + " " + net["cipher"].strip()).strip()
        if net.get("auth"):
            sec = (sec + " " + net["auth"].strip()).strip()
        sec = (sec[:17] + "…") if len(sec) > 18 else sec
        vendor = macVendor(net["bssid"], maxLen=16) or "-"
        band = channelToBand(net["ch"])
        print(
            f"{i:<2}{mark}  {net['bssid']:<20} {vendor:<16} {net['ch']:<4} {band:<10} "
            f"{net['pwr']:<5} {users:<6} {sec:<18} {net['essid']}"
        )

    print("\n0. Volver al menu principal")

    while True:
        sel = input("Selecciona objetivo: ").strip()

        if sel == "0":
            announce("Volviendo al menu principal...", level="INFO", say=False)
            time.sleep(0.5)
            return None

        if not sel.isdigit():
            announce("Seleccion invalida. Debes introducir un numero.", level="WARN")
            continue

        selNum = int(sel)
        if selNum < 1 or selNum > len(networks):
            announce("Objetivo fuera de rango.", level="WARN")
            continue

        return networks[selNum - 1]
