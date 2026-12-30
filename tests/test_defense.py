#!/usr/bin/env python3
"""Tests de la deteccion defensiva (rogue AP y deauth flood)."""

from collections import Counter

from utilitis.defense import (
    detectDeauthFlood, detectRogueAps, parseTsharkDeauthSources,
)


def testDetectRogueApsMismoEssidVariosBssid():
    networks = [
        {"essid": "CasaWifi", "bssid": "AA:BB:CC:00:00:01", "privacy": "WPA2", "cipher": "CCMP"},
        {"essid": "CasaWifi", "bssid": "11:22:33:44:55:66", "privacy": "WPA2", "cipher": "CCMP"},
    ]
    alerts = detectRogueAps(networks)
    assert len(alerts) == 1
    assert alerts[0].essid == "CasaWifi"
    assert len(alerts[0].bssids) == 2


def testDetectRogueApsIgnoraEssidUnicoYOculto():
    networks = [
        {"essid": "SoloUno", "bssid": "AA:BB:CC:00:00:01"},
        {"essid": "(Red Oculta)", "bssid": "AA:BB:CC:00:00:02"},
        {"essid": "", "bssid": "AA:BB:CC:00:00:03"},
    ]
    assert detectRogueAps(networks) == []


def testDetectRogueApsCifradoIncoherente():
    networks = [
        {"essid": "Cafe", "bssid": "AA:BB:CC:00:00:01", "privacy": "WPA2", "cipher": "CCMP"},
        {"essid": "Cafe", "bssid": "AA:BB:CC:00:00:02", "privacy": "OPN", "cipher": ""},
    ]
    alerts = detectRogueAps(networks)
    assert alerts
    assert any("cifrados incoherentes" in r for r in alerts[0].reasons)


def testDetectRogueApsListaBlancaElevaSeveridad():
    networks = [
        {"essid": "Corp", "bssid": "AA:BB:CC:00:00:01"},
        {"essid": "Corp", "bssid": "DE:AD:BE:EF:00:01"},
    ]
    alerts = detectRogueAps(networks, knownBssids=["AA:BB:CC:00:00:01"])
    assert alerts
    assert alerts[0].severity == "alert"


def testDetectRogueApsEssidConocidoBssidDesconocido():
    networks = [{"essid": "Corp", "bssid": "DE:AD:BE:EF:00:01"}]
    alerts = detectRogueAps(networks, knownBssids=["AA:BB:CC:00:00:01"])
    assert alerts
    assert alerts[0].severity == "alert"


def testDetectDeauthFloodUmbral():
    counts = Counter({"AA:AA:AA:AA:AA:AA": 100, "BB:BB:BB:BB:BB:BB": 5})
    alerts = detectDeauthFlood(counts, windowSeconds=10, threshold=30)
    assert len(alerts) == 1
    assert alerts[0].source == "AA:AA:AA:AA:AA:AA"
    assert alerts[0].count == 100
    assert alerts[0].ratePerSec == 10.0


def testDetectDeauthFloodVentanaCero():
    # windowSeconds invalido no debe dividir por cero.
    alerts = detectDeauthFlood({"X": 50}, windowSeconds=0, threshold=10)
    assert alerts and alerts[0].ratePerSec == 50.0


def testParseTsharkDeauthSources():
    out = "AA:AA\nAA:AA\nBB:BB\n\n  \nAA:AA\n"
    counts = parseTsharkDeauthSources(out)
    assert counts["AA:AA"] == 3
    assert counts["BB:BB"] == 1
