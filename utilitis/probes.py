#!/usr/bin/env python3
"""Recoleccion de probe requests y reconstruccion de la PNL de los clientes.

Muchos dispositivos emiten *probe requests* buscando las redes que tienen
guardadas (su Preferred Network List, PNL). Escuchar esas sondas de forma pasiva
revela, sin atacar a nadie, a que redes se han conectado antes los clientes
cercanos: util para el reconocimiento (identificar dispositivos, elegir el
ESSID de un Evil Twin con permiso) y para concienciacion defensiva (ver cuanta
informacion filtra un movil con la PNL abierta).

airodump-ng ya expone la columna ``Probes`` por estacion; este modulo reutiliza
el parser de ``recon`` y agrega esa informacion. La agregacion es pura para
poder testearla.
"""

from __future__ import annotations

import csv
import io
import json
from collections import defaultdict
from typing import Iterable

from utilitis.common import isValidMac, macVendor


def splitProbes(probes: object) -> list[str]:
    """Parte el campo ``Probes`` de airodump en nombres de red individuales.

    Args:
        probes: Valor del campo ``Probes`` (cadena con redes separadas por
            comas), o None.

    Returns:
        Lista de ESSID sondeados, sin vacios ni duplicados preservando el orden.
    """
    if not probes:
        return []
    seen: list[str] = []
    for part in str(probes).split(","):
        name = part.strip()
        if name and name not in seen:
            seen.append(name)
    return seen


def aggregateProbes(stations: Iterable[dict]) -> dict[str, list[str]]:
    """Agrupa los clientes por el ESSID que sondean (PNL inversa).

    Args:
        stations: Estaciones parseadas (dicts con ``mac`` y, opcionalmente,
            ``probes``), tal como las produce ``recon._parseReconCsv``.

    Returns:
        Diccionario ``essid -> [MACs que lo sondean]`` ordenado por numero de
        clientes descendente (via :func:`sortedProbeItems` para presentarlo).
    """
    byEssid: dict[str, set] = defaultdict(set)
    for st in stations:
        mac = (st.get("mac") or "").strip()
        if not mac:
            continue
        for essid in splitProbes(st.get("probes")):
            byEssid[essid].add(mac)
    return {essid: sorted(macs) for essid, macs in byEssid.items()}


def clientPnl(stations: Iterable[dict]) -> dict[str, list[str]]:
    """Devuelve la PNL por cliente: ``MAC -> [ESSID sondeados]``.

    Args:
        stations: Estaciones parseadas.

    Returns:
        Diccionario ``mac -> lista de ESSID`` (solo clientes que sondean algo).
    """
    result: dict[str, list[str]] = {}
    for st in stations:
        mac = (st.get("mac") or "").strip()
        if not mac:
            continue
        probes = splitProbes(st.get("probes"))
        if probes:
            result[mac] = probes
    return result


def sortedProbeItems(byEssid: dict[str, list[str]]) -> list[tuple[str, list[str]]]:
    """Ordena el resultado de :func:`aggregateProbes` por popularidad."""
    return sorted(byEssid.items(), key=lambda kv: (-len(kv[1]), kv[0].lower()))


def probesToCsv(byEssid: dict[str, list[str]]) -> str:
    """Serializa la PNL inversa a CSV (``essid,clientes,macs``)."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["essid", "clientes", "macs"])
    for essid, macs in sortedProbeItems(byEssid):
        writer.writerow([essid, len(macs), " ".join(macs)])
    return buffer.getvalue()


def probesToJson(byEssid: dict[str, list[str]], byClient: dict[str, list[str]]) -> str:
    """Serializa la recoleccion completa (por ESSID y por cliente) a JSON."""
    doc = {
        "schema": "aircrackmanager/probes/1",
        "byEssid": {essid: macs for essid, macs in sortedProbeItems(byEssid)},
        "byClient": byClient,
    }
    return json.dumps(doc, ensure_ascii=False, indent=2)


def probeHarvestMenu() -> None:
    """Escanea de forma pasiva y muestra/guarda la PNL de los clientes."""
    from utilitis.activeDisable import loadMonitorIface
    from utilitis.common import (
        BOLD, GRAY, GREEN, RESET, YELLOW,
        announce, capturesPath, isValidIface, requireTools,
    )
    from utilitis.recon import _liveScan, _parseReconCsv
    from utilitis import session

    iface = loadMonitorIface()
    if not iface or not isValidIface(iface):
        announce("No hay interfaz en modo monitor valida.", level="WARN")
        return
    if not requireTools("airodump-ng"):
        return

    announce("Escucha pasiva de probe requests. Deja pasar unos segundos...", level="INFO", say=False)
    csvFile = _liveScan(iface)
    if not csvFile:
        announce("No se genero ninguna captura de escaneo.", level="WARN")
        return

    _networks, stations = _parseReconCsv(csvFile)
    byEssid = aggregateProbes(stations)
    byClient = clientPnl(stations)

    if not byEssid:
        announce("No se capturaron probe requests con nombre de red.", level="WARN")
        print(f"{GRAY}    Los dispositivos modernos a menudo no revelan su PNL en reposo.{RESET}")
        return

    print(f"\n{BOLD}Redes sondeadas por los clientes cercanos (PNL inversa){RESET}")
    print("-" * 70)
    for essid, macs in sortedProbeItems(byEssid):
        print(f"{GREEN}{essid}{RESET}  {GRAY}({len(macs)} cliente(s)){RESET}")
        for mac in macs:
            vendor = macVendor(mac, maxLen=20) if isValidMac(mac) else ""
            tag = f"  {GRAY}{vendor}{RESET}" if vendor else ""
            print(f"    - {mac}{tag}")
    print("-" * 70)

    outDir = capturesPath()
    try:
        csvPath = outDir / "probes.csv"
        jsonPath = outDir / "probes.json"
        csvPath.write_text(probesToCsv(byEssid), encoding="utf-8")
        jsonPath.write_text(probesToJson(byEssid, byClient), encoding="utf-8")
        print(f"{GREEN}[+] Guardado:{RESET} {csvPath}")
        print(f"{GREEN}[+] Guardado:{RESET} {jsonPath}")
        session.record(
            "probe-harvest",
            essids=len(byEssid),
            clients=len(byClient),
            csv=str(csvPath),
        )
    except Exception as exc:
        print(f"{YELLOW}[!] No se pudo guardar el informe de probes: {exc}{RESET}")
