#!/usr/bin/env python3
"""Tests de la exportacion WiGLE y del parseo de gpsd."""

import subprocess

import pytest

from utilitis import wardriving
from utilitis.wardriving import (
    GpsFix, authMode, buildWigleCsv, parseGpsdTpv, readGpsFix, wigleRow,
)


def testAuthMode():
    assert authMode({"privacy": "WPA2", "cipher": "CCMP", "auth": "PSK"}) == "[WPA2-PSK-CCMP][ESS]"
    assert authMode({"privacy": "OPN"}) == "[OPN][ESS]"
    assert authMode({}) == "[OPN][ESS]"
    assert authMode({"privacy": "WPA3", "auth": "SAE", "cipher": "CCMP"}) == "[WPA3-SAE-CCMP][ESS]"


def testWigleRowOrden():
    net = {
        "bssid": "AA:BB:CC:00:00:01", "essid": "Red", "ch": "6", "pwr": "-40",
        "privacy": "WPA2", "cipher": "CCMP", "auth": "PSK",
        "lat": "40.1", "lon": "-3.7", "alt": "650", "firstSeen": "2026-01-01 10:00:00",
    }
    row = wigleRow(net)
    assert row[0] == "AA:BB:CC:00:00:01"
    assert row[1] == "Red"
    assert row[2] == "[WPA2-PSK-CCMP][ESS]"
    assert row[3] == "2026-01-01 10:00:00"
    assert row[4] == "6"
    assert row[6] == "40.1"
    assert row[7] == "-3.7"
    assert row[-1] == "WIFI"


def testBuildWigleCsvCabeceras():
    nets = [{"bssid": "AA:BB:CC:00:00:01", "essid": "Red", "firstSeen": "2026-01-01 10:00:00"}]
    csv = buildWigleCsv(nets, appRelease="9.9.9")
    lines = csv.splitlines()
    assert lines[0].startswith("WigleWifi-1.4,appRelease=9.9.9")
    assert lines[1].startswith("MAC,SSID,AuthMode,FirstSeen,Channel,RSSI")
    assert "AA:BB:CC:00:00:01" in lines[2]


def testBuildWigleCsvDescartaSinBssid():
    nets = [{"essid": "SinBssid"}, {"bssid": "AA:BB:CC:00:00:02", "essid": "Ok"}]
    csv = buildWigleCsv(nets)
    assert "SinBssid" not in csv
    assert "AA:BB:CC:00:00:02" in csv


def testParseGpsdTpvUltimaPosicionValida():
    text = "\n".join([
        '{"class":"VERSION"}',
        '{"class":"TPV","lat":40.0,"lon":-3.0}',
        '{"class":"TPV","mode":1}',           # sin fijacion: sin lat/lon
        '{"class":"TPV","lat":41.5,"lon":-3.6,"alt":655.0}',
        "basura no json",
    ])
    fix = parseGpsdTpv(text)
    assert isinstance(fix, GpsFix)
    assert fix.lat == 41.5
    assert fix.lon == -3.6
    assert fix.alt == 655.0


def testParseGpsdTpvSinFijacion():
    assert parseGpsdTpv('{"class":"TPV","mode":1}') is None
    assert parseGpsdTpv("") is None


@pytest.mark.parametrize("asBytes", [True, False])
def testReadGpsFixAprovechaSalidaParcial(monkeypatch, asBytes):
    text = '{"class":"TPV","lat":40.0,"lon":-3.0}\n'

    def fakeRun(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 2, output=text.encode() if asBytes else text)

    monkeypatch.setattr(wardriving, "gpsAvailable", lambda: True)
    monkeypatch.setattr(wardriving.subprocess, "run", fakeRun)
    fix = readGpsFix(timeout=2)
    assert fix is not None and (fix.lat, fix.lon) == (40.0, -3.0)
