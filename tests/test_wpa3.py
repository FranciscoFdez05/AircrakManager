#!/usr/bin/env python3
"""Tests de la auditoria WPA3 (parte determinista, sin hardware ni red).

Cubren la generacion del hostapd.conf del gemelo WPA2 usado en el downgrade de
modo transicion y la validacion previa de interfaz/BSSID/canal de
_prepareMonitor. El resto del modulo es flujo interactivo (terminales externas,
input) y queda fuera del alcance de estos tests unitarios.
"""

from pathlib import Path
from types import SimpleNamespace

import utilitis.wpa3 as wpa3


def _fakeRunCommand(stdout: str):
    """Devuelve un stub de runCommand que simula la salida de tshark."""
    return lambda *a, **k: SimpleNamespace(stdout=stdout, returncode=0)


def _patchMfpEnv(monkeypatch, stdout: str, hasTshark: bool = True):
    monkeypatch.setattr(wpa3, "toolInstalled", lambda name: hasTshark)
    monkeypatch.setattr(wpa3, "setChannel", lambda iface, ch: None)
    monkeypatch.setattr(wpa3, "runCommand", _fakeRunCommand(stdout))


def testRogueConfigEsWpa2Only(tmp_path: Path):
    conf = wpa3._writeWpa2RogueConfig(tmp_path, "wlan0", "MiRed", "6", "abcdef0123456789")
    text = conf.read_text()

    # El gemelo debe forzar WPA2-PSK/CCMP para provocar la degradacion.
    assert "wpa=2" in text
    assert "wpa_key_mgmt=WPA-PSK" in text
    assert "rsn_pairwise=CCMP" in text
    # No debe anunciar SAE: el objetivo es que el cliente caiga a WPA2.
    assert "SAE" not in text
    assert "ssid=MiRed" in text
    assert "channel=6" in text
    # La PSK señuelo recibida debe quedar reflejada en la configuracion.
    assert "wpa_passphrase=abcdef0123456789" in text


def testRogueConfigReflejaInterfazYEssid(tmp_path: Path):
    conf = wpa3._writeWpa2RogueConfig(tmp_path, "wlan1", "Oficina", "11", "claveSeñuelo123")
    text = conf.read_text()
    assert "interface=wlan1" in text
    assert "ssid=Oficina" in text
    assert "channel=11" in text


def testPrepareMonitorSinTargetDevuelveNone():
    assert wpa3._prepareMonitor(None) is None


def testPrepareMonitorBssidInvalidoDevuelveNone(monkeypatch):
    monkeypatch.setattr(wpa3, "loadMonitorIface", lambda: "wlan0mon")
    monkeypatch.setattr(wpa3, "setChannel", lambda iface, ch: None)
    target = {"bssid": "no-es-una-mac", "ch": "6"}
    assert wpa3._prepareMonitor(target) is None


def testPrepareMonitorCanalInvalidoDevuelveNone(monkeypatch):
    monkeypatch.setattr(wpa3, "loadMonitorIface", lambda: "wlan0mon")
    monkeypatch.setattr(wpa3, "setChannel", lambda iface, ch: None)
    target = {"bssid": "AA:BB:CC:DD:EE:FF", "ch": "999"}
    assert wpa3._prepareMonitor(target) is None


def testPrepareMonitorValidoDevuelveTupla(monkeypatch):
    llamadas = {}

    def fakeSetChannel(iface, ch):
        llamadas["iface"] = iface
        llamadas["ch"] = ch

    monkeypatch.setattr(wpa3, "loadMonitorIface", lambda: "wlan0mon")
    monkeypatch.setattr(wpa3, "setChannel", fakeSetChannel)

    target = {"bssid": "AA:BB:CC:DD:EE:FF", "ch": "6"}
    result = wpa3._prepareMonitor(target)

    assert result == ("wlan0mon", "AA:BB:CC:DD:EE:FF", "6")
    # Debe fijar el canal del objetivo en la interfaz de monitor.
    assert llamadas == {"iface": "wlan0mon", "ch": "6"}


def testDetectMfpSinTsharkDevuelveNone(monkeypatch):
    _patchMfpEnv(monkeypatch, "", hasTshark=False)
    assert wpa3._detectMfp("wlan0mon", "AA:BB:CC:DD:EE:FF", "6") is None


def testDetectMfpObligatorio(monkeypatch):
    _patchMfpEnv(monkeypatch, "1\t1\n1\t1\n")
    assert wpa3._detectMfp("wlan0mon", "AA:BB:CC:DD:EE:FF", "6") == "obligatorio"


def testDetectMfpSoportadoNoObligatorio(monkeypatch):
    _patchMfpEnv(monkeypatch, "0\t1\n0\t1\n")
    assert wpa3._detectMfp("wlan0mon", "AA:BB:CC:DD:EE:FF", "6") == "soportado"


def testDetectMfpAusente(monkeypatch):
    _patchMfpEnv(monkeypatch, "0\t0\n")
    assert wpa3._detectMfp("wlan0mon", "AA:BB:CC:DD:EE:FF", "6") == "ausente"


def testDetectMfpSinBeaconsDevuelveNone(monkeypatch):
    _patchMfpEnv(monkeypatch, "   \n")
    assert wpa3._detectMfp("wlan0mon", "AA:BB:CC:DD:EE:FF", "6") is None
