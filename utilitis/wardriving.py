#!/usr/bin/env python3
"""Wardriving: escaneo geolocalizado y exportacion a formato WiGLE.

Recorre el entorno capturando redes de forma pasiva y, si hay un GPS disponible
via ``gpsd`` (``gpspipe``), etiqueta cada red con las coordenadas de la primera
vez que se vio. El resultado se exporta en CSV con el formato ``WigleWifi-1.4``,
que acepta directamente `wigle.net <https://wigle.net>`_ y herramientas como
Kismet.

Sin GPS el flujo sigue siendo util como inventario de redes: el CSV se genera
igualmente con las coordenadas en blanco.

La construccion del CSV y el parseo de la salida de ``gpspipe`` son puros (sin
procesos ni disco) para poder testearlos.
"""

from __future__ import annotations

import io
import json
import subprocess
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Optional

from utilitis.common import toolInstalled

WIGLE_HEADER = (
    "MAC,SSID,AuthMode,FirstSeen,Channel,RSSI,"
    "CurrentLatitude,CurrentLongitude,AltitudeMeters,AccuracyMeters,Type"
)


@dataclass
class GpsFix:
    """Una posicion GPS instantanea."""

    lat: float
    lon: float
    alt: Optional[float] = None


def parseGpsdTpv(text: str) -> Optional[GpsFix]:
    """Extrae la ultima posicion valida de la salida JSON de ``gpspipe -w``.

    ``gpspipe -w`` emite una linea JSON por mensaje de gpsd; los de clase
    ``TPV`` (time-position-velocity) llevan ``lat``/``lon`` cuando hay fijacion.

    Args:
        text: Salida de ``gpspipe -w`` (varias lineas JSON).

    Returns:
        El ultimo :class:`GpsFix` con lat/lon validos, o None si no hay ninguno.
    """
    fix: Optional[GpsFix] = None
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line[0] != "{":
            continue
        try:
            msg = json.loads(line)
        except (ValueError, TypeError):
            continue
        if msg.get("class") != "TPV":
            continue
        lat = msg.get("lat")
        lon = msg.get("lon")
        if isinstance(lat, (int, float)) and isinstance(lon, (int, float)):
            alt = msg.get("alt")
            fix = GpsFix(float(lat), float(lon), float(alt) if isinstance(alt, (int, float)) else None)
    return fix


def gpsAvailable() -> bool:
    """True si hay un cliente ``gpspipe`` (gpsd) disponible en el PATH."""
    return toolInstalled("gpspipe")


def readGpsFix(timeout: float = 5.0) -> Optional[GpsFix]:
    """Lee una posicion de gpsd, o None si no hay GPS o no hay fijacion.

    Args:
        timeout: Segundos maximos a esperar por una posicion.

    Returns:
        Un :class:`GpsFix`, o None.
    """
    if not gpsAvailable():
        return None
    try:
        res = subprocess.run(
            ["gpspipe", "-w", "-n", "10"],
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        # gpsd emite unos pocos mensajes por segundo: al agotar el tiempo se
        # aprovecha la posicion que ya haya llegado en lugar de descartarla.
        partial = exc.stdout or ""
        if isinstance(partial, bytes):
            partial = partial.decode("utf-8", errors="replace")
        return parseGpsdTpv(partial)
    except (OSError, subprocess.SubprocessError):
        return None
    return parseGpsdTpv(res.stdout or "")


def authMode(net: dict) -> str:
    """Construye la cadena AuthMode de WiGLE a partir de una red parseada.

    Args:
        net: Red con campos opcionales ``privacy``, ``cipher`` y ``auth``.

    Returns:
        Algo como ``[WPA2-PSK-CCMP][ESS]``; ``[OPN][ESS]`` si esta abierta.
    """
    privacy = (net.get("privacy") or "").strip().upper()
    cipher = (net.get("cipher") or "").strip().upper()
    auth = (net.get("auth") or "").strip().upper()
    if not privacy or privacy in ("OPN", "OPEN"):
        return "[OPN][ESS]"
    parts = [p for p in (privacy, auth, cipher) if p]
    return f"[{'-'.join(parts)}][ESS]"


def wigleRow(net: dict) -> list:
    """Convierte una red (con geo opcional) en una fila CSV de WiGLE.

    Args:
        net: Red parseada; puede incluir ``lat``, ``lon``, ``alt`` y
            ``firstSeen``.

    Returns:
        Lista de campos en el orden de :data:`WIGLE_HEADER`.
    """
    firstSeen = net.get("firstSeen") or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return [
        net.get("bssid", ""),
        net.get("essid", ""),
        authMode(net),
        firstSeen,
        net.get("ch", ""),
        net.get("pwr", ""),
        net.get("lat", ""),
        net.get("lon", ""),
        net.get("alt", ""),
        net.get("accuracy", ""),
        "WIFI",
    ]


def buildWigleCsv(networks: Iterable[dict], *, appRelease: str = "1.1.0") -> str:
    """Genera el CSV completo en formato ``WigleWifi-1.4``.

    Args:
        networks: Redes a exportar, con geolocalizacion opcional.
        appRelease: Version de la aplicacion, para la linea de cabecera.

    Returns:
        El contenido del fichero CSV como cadena.
    """
    buffer = io.StringIO()
    buffer.write(
        f"WigleWifi-1.4,appRelease={appRelease},model=AircrackManager,"
        f"release={appRelease},device=AircrackManager,display=,board=,brand=\n"
    )
    buffer.write(WIGLE_HEADER + "\n")
    import csv as _csv

    writer = _csv.writer(buffer)
    for net in networks:
        if net.get("bssid"):
            writer.writerow(wigleRow(net))
    return buffer.getvalue()


def wardrivingMenu(appRelease: str = "1.1.0") -> None:
    """Escaneo geolocalizado con exportacion a WiGLE CSV."""
    from utilitis.activeDisable import loadMonitorIface
    from utilitis.common import (
        GRAY, GREEN, RESET, YELLOW,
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

    hasGps = gpsAvailable()
    if hasGps:
        fix = readGpsFix()
        if fix:
            announce(f"GPS con fijacion: {fix.lat:.5f}, {fix.lon:.5f}", level="OK", say=False)
        else:
            announce("gpspipe disponible pero sin fijacion GPS todavia.", level="WARN")
    else:
        announce("Sin GPS (gpspipe): el CSV se exportara sin coordenadas.", level="INFO", say=False)
        print(f"{GRAY}    Instala gpsd + gpspipe y conecta un receptor para geolocalizar.{RESET}")

    # Mapa bssid -> red, con la primera posicion GPS con la que se vio.
    collected: dict[str, dict] = {}

    def _onRefresh(networks, _stations, _elapsed):
        fix = readGpsFix(timeout=2.0) if hasGps else None
        for net in networks:
            bssid = (net.get("bssid") or "").strip()
            if not bssid or bssid in collected:
                continue
            entry = dict(net)
            if fix:
                entry["lat"] = f"{fix.lat:.6f}"
                entry["lon"] = f"{fix.lon:.6f}"
                if fix.alt is not None:
                    entry["alt"] = f"{fix.alt:.1f}"
            entry["firstSeen"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            collected[bssid] = entry

    announce("Escaneando. Muevete para cubrir mas terreno; Ctrl+C para terminar.", level="INFO", say=False)
    csvFile = _liveScan(iface, onRefresh=_onRefresh)

    # Completamos con lo que haya en el CSV final por si el callback se perdio algo.
    if csvFile:
        networks, _stations = _parseReconCsv(csvFile)
        for net in networks:
            bssid = (net.get("bssid") or "").strip()
            if bssid and bssid not in collected:
                entry = dict(net)
                entry.setdefault("firstSeen", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
                collected[bssid] = entry

    if not collected:
        announce("No se capturo ninguna red.", level="WARN")
        return

    outDir = capturesPath()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    outPath = outDir / f"wardriving_{stamp}.wigle.csv"
    try:
        outPath.write_text(
            buildWigleCsv(collected.values(), appRelease=appRelease),
            encoding="utf-8",
        )
    except Exception as exc:
        print(f"{YELLOW}[!] No se pudo escribir el CSV: {exc}{RESET}")
        return

    withGeo = sum(1 for n in collected.values() if n.get("lat"))
    print(f"\n{GREEN}[+] {len(collected)} redes exportadas ({withGeo} con coordenadas).{RESET}")
    print(f"{GREEN}[+] WiGLE CSV:{RESET} {outPath}")
    print(f"{GRAY}    Subelo a wigle.net o abrelo con Kismet.{RESET}")
    session.record(
        "wardriving",
        networks=len(collected),
        geolocated=withGeo,
        file=str(outPath),
    )
