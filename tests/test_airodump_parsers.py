#!/usr/bin/env python3
"""Tests de los parsers del CSV de airodump-ng y del orden por senal.

El parseo del CSV de airodump-ng es el nucleo funcional del escaneo: de el
salen las redes y los clientes que se muestran y se eligen como objetivo. El
CSV es irregular (dos secciones, filas a medias mientras se escribe, columnas
en distinto orden segun version), asi que se cubren tanto el caso normal como
los casos limite que no deben provocar un IndexError ni datos corruptos.
"""

import csv
from collections import Counter

import pytest

from utilitis.showNetworks import _parseAirodumpCsv, _signalKey
from utilitis.showClients import _parseStations


# Cabeceras reales de airodump-ng (orden por defecto).
_AP_HEADER = (
    "BSSID, First time seen, Last time seen, channel, Speed, Privacy, "
    "Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key"
)
_ST_HEADER = "Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probes"


def _writeCsv(tmpPath, text: str) -> str:
    """Escribe un CSV de prueba y devuelve su ruta como str."""
    f = tmpPath / "scan-01.csv"
    f.write_text(text, encoding="utf-8")
    return str(f)


def _apRow(bssid, channel, power, essid, privacy="WPA2", cipher="CCMP", auth="PSK"):
    """Construye una fila de AP coherente con _AP_HEADER (15 columnas)."""
    return (
        f"{bssid}, 2024-01-01 10:00:00, 2024-01-01 10:05:00, {channel}, 54, "
        f"{privacy}, {cipher}, {auth}, {power}, 100, 10, 0.0.0.0, {len(essid)}, {essid}, "
    )


def _stRow(mac, power, packets, bssid):
    """Construye una fila de estacion coherente con _ST_HEADER (7 columnas)."""
    return (
        f"{mac}, 2024-01-01 10:00:00, 2024-01-01 10:05:00, {power}, {packets}, {bssid}, "
    )


def testParseAirodumpCsvCasoNormal(tmp_path):
    text = "\n".join([
        _AP_HEADER,
        _apRow("AA:BB:CC:DD:EE:01", 6, -45, "MiRed"),
        _apRow("AA:BB:CC:DD:EE:02", 11, -70, "OtraRed", privacy="WPA3"),
        "",
        _ST_HEADER,
        _stRow("11:22:33:44:55:66", -50, 25, "AA:BB:CC:DD:EE:01"),
        _stRow("77:88:99:AA:BB:CC", -60, 10, "AA:BB:CC:DD:EE:01"),
    ])
    networks, clients = _parseAirodumpCsv(_writeCsv(tmp_path, text))

    assert len(networks) == 2
    red1 = next(n for n in networks if n["bssid"] == "AA:BB:CC:DD:EE:01")
    assert red1["ch"] == "6"
    assert red1["pwr"] == "-45"
    assert red1["essid"] == "MiRed"
    assert red1["privacy"] == "WPA2"
    # Dos estaciones asociadas al primer AP.
    assert clients["AA:BB:CC:DD:EE:01"] == 2


def testParseAirodumpCsvRedOcultaUsaPlaceholder(tmp_path):
    text = "\n".join([
        _AP_HEADER,
        _apRow("AA:BB:CC:DD:EE:03", 1, -55, ""),
    ])
    networks, _ = _parseAirodumpCsv(_writeCsv(tmp_path, text))
    assert networks[0]["essid"] == "(Red Oculta)"


def testParseAirodumpCsvDescartaEstacionNoAsociada(tmp_path):
    text = "\n".join([
        _AP_HEADER,
        _apRow("AA:BB:CC:DD:EE:01", 6, -45, "MiRed"),
        "",
        _ST_HEADER,
        _stRow("11:22:33:44:55:66", -50, 25, "(not associated)"),
    ])
    _, clients = _parseAirodumpCsv(_writeCsv(tmp_path, text))
    assert clients == Counter()


def testParseAirodumpCsvFilaTruncadaNoRompe(tmp_path):
    # Fila de AP incompleta (airodump escribiendo el fichero a medias): debe
    # ignorarse sin lanzar IndexError, y la fila completa si parsearse.
    text = "\n".join([
        _AP_HEADER,
        "AA:BB:CC:DD:EE:FF, 2024-01-01 10:00:00",
        _apRow("AA:BB:CC:DD:EE:09", 9, -40, "Buena"),
    ])
    networks, _ = _parseAirodumpCsv(_writeCsv(tmp_path, text))
    assert [n["bssid"] for n in networks] == ["AA:BB:CC:DD:EE:09"]


def testParseAirodumpCsvColumnasEnOtroOrden(tmp_path):
    # airodump-ng siempre emite BSSID como primera columna (asi se detecta la
    # seccion de APs), pero el orden de las columnas intermedias varia entre
    # versiones. _idx las localiza por nombre, no por posicion.
    header = "BSSID, ESSID, Power, channel, Privacy, Cipher, Authentication"
    row = "AA:BB:CC:DD:EE:01, MiRed, -42, 6, WPA2, CCMP, PSK"
    networks, _ = _parseAirodumpCsv(_writeCsv(tmp_path, header + "\n" + row))
    assert networks[0]["bssid"] == "AA:BB:CC:DD:EE:01"
    assert networks[0]["ch"] == "6"
    assert networks[0]["pwr"] == "-42"
    assert networks[0]["essid"] == "MiRed"


def testParseAirodumpCsvFicheroInexistenteDevuelveVacio(tmp_path, monkeypatch):
    # El fallo de lectura se informa, no se propaga: silenciamos announce para
    # no escribir en el log del proyecto durante el test.
    import utilitis.showNetworks as sn
    monkeypatch.setattr(sn, "announce", lambda *a, **k: None)
    networks, clients = _parseAirodumpCsv(str(tmp_path / "no_existe.csv"))
    assert networks == []
    assert clients == Counter()


def testParseStationsCasoNormalYDescartes(tmp_path):
    text = "\n".join([
        _ST_HEADER,
        _stRow("11:22:33:44:55:66", -50, 25, "AA:BB:CC:DD:EE:01"),
        _stRow("", -60, 10, "AA:BB:CC:DD:EE:01"),              # mac vacia -> descartada
        _stRow("AA:AA:AA:AA:AA:AA", -70, 5, "(not associated)"),  # sin AP -> descartada
    ])
    stations = _parseStations(_writeCsv(tmp_path, text))
    assert len(stations) == 1
    assert stations[0]["mac"] == "11:22:33:44:55:66"
    assert stations[0]["pwr"] == "-50"
    assert stations[0]["packets"] == "25"


def testParseStationsFicheroInexistenteDevuelveNone(tmp_path, monkeypatch):
    import utilitis.showClients as sc
    monkeypatch.setattr(sc, "announce", lambda *a, **k: None)
    assert _parseStations(str(tmp_path / "no_existe.csv")) is None


@pytest.mark.parametrize(
    "pwr,expected",
    [
        ("-45", -45),
        ("-30", -30),
        ("0", 0),
        ("-1", -9999),    # no medido por el driver
        ("", -9999),
        ("abc", -9999),
        (None, -9999),
        ("  -55  ", -55),
    ],
)
def testSignalKey(pwr, expected):
    assert _signalKey(pwr) == expected


def testSignalKeyOrdenaDeMayorAMenorYManaDesconocidosAlFinal():
    pwrs = ["-70", "-1", "-45", "abc", "-55"]
    ordered = sorted(pwrs, key=_signalKey, reverse=True)
    # Mejor senal primero (-45), desconocidos ('-1','abc') al final.
    assert ordered[0] == "-45"
    assert ordered[1] == "-55"
    assert ordered[2] == "-70"
    assert set(ordered[3:]) == {"-1", "abc"}
