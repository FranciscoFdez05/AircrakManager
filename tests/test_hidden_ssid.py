#!/usr/bin/env python3
"""Tests del revelado de redes ocultas (parser del CSV y deteccion de oculto).

Solo se cubre la parte testeable sin hardware: la clasificacion de un ESSID como
oculto o revelado y la lectura del estado del AP objetivo desde el CSV de
airodump-ng (ESSID revelado y numero de clientes asociados). El flujo que lanza
airodump-ng/aireplay-ng no se testea aqui porque depende de la radio.
"""

from utilitis.hiddenSsid import _looksHidden, _readApState


_AP_HEADER = (
    "BSSID, First time seen, Last time seen, channel, Speed, Privacy, "
    "Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key"
)
_ST_HEADER = "Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probes"


def _writeCsv(tmpPath, text: str) -> str:
    f = tmpPath / "hidden-01.csv"
    f.write_text(text, encoding="utf-8")
    return str(f)


def _apRow(bssid, essid, channel=6, power=-45):
    return (
        f"{bssid}, 2024-01-01 10:00:00, 2024-01-01 10:05:00, {channel}, 54, "
        f"WPA2, CCMP, PSK, {power}, 100, 10, 0.0.0.0, {len(essid)}, {essid}, "
    )


def _stRow(mac, bssid, power=-50, packets=10):
    return (
        f"{mac}, 2024-01-01 10:00:00, 2024-01-01 10:05:00, {power}, {packets}, {bssid}, "
    )


def testLooksHiddenDetectaVacioYMarcadores():
    assert _looksHidden("") is True
    assert _looksHidden("   ") is True
    assert _looksHidden("\x00\x00\x00") is True
    assert _looksHidden("<length:  5>") is True


def testLooksHiddenDetectaNombreReal():
    assert _looksHidden("MiRed") is False
    assert _looksHidden("  MiRed  ") is False


def testReadApStateDevuelveEssidReveladoYClientes(tmp_path):
    text = "\n".join([
        _AP_HEADER,
        _apRow("AA:BB:CC:DD:EE:01", "RedSecreta"),
        "",
        _ST_HEADER,
        _stRow("11:22:33:44:55:66", "AA:BB:CC:DD:EE:01"),
        _stRow("77:88:99:AA:BB:CC", "AA:BB:CC:DD:EE:01"),
    ])
    essid, clients = _readApState(_writeCsv(tmp_path, text), "AA:BB:CC:DD:EE:01")
    assert essid == "RedSecreta"
    assert clients == 2


def testReadApStateEssidAunOculto(tmp_path):
    text = "\n".join([
        _AP_HEADER,
        _apRow("AA:BB:CC:DD:EE:01", ""),
        "",
        _ST_HEADER,
        _stRow("11:22:33:44:55:66", "AA:BB:CC:DD:EE:01"),
    ])
    essid, clients = _readApState(_writeCsv(tmp_path, text), "AA:BB:CC:DD:EE:01")
    assert essid is None
    assert clients == 1


def testReadApStateIgnoraClientesDeOtrosBssid(tmp_path):
    text = "\n".join([
        _AP_HEADER,
        _apRow("AA:BB:CC:DD:EE:01", "RedSecreta"),
        "",
        _ST_HEADER,
        _stRow("11:22:33:44:55:66", "AA:BB:CC:DD:EE:01"),
        _stRow("DE:AD:BE:EF:00:01", "FF:FF:FF:FF:FF:FF"),
        _stRow("DE:AD:BE:EF:00:02", "(not associated)"),
    ])
    essid, clients = _readApState(_writeCsv(tmp_path, text), "AA:BB:CC:DD:EE:01")
    assert essid == "RedSecreta"
    assert clients == 1


def testReadApStateBssidInsensibleAMayusculas(tmp_path):
    text = "\n".join([
        _AP_HEADER,
        _apRow("aa:bb:cc:dd:ee:01", "RedSecreta"),
    ])
    essid, _ = _readApState(_writeCsv(tmp_path, text), "AA:BB:CC:DD:EE:01")
    assert essid == "RedSecreta"


def testReadApStateFicheroInexistente(tmp_path):
    essid, clients = _readApState(str(tmp_path / "no_existe.csv"), "AA:BB:CC:DD:EE:01")
    assert essid is None
    assert clients == 0


def testNormalizeDeauthCount():
    from utilitis.hiddenSsid import normalizeDeauthCount, DEAUTH_COUNT_DEFAULT

    assert normalizeDeauthCount("12") == "12"
    assert normalizeDeauthCount("") == DEAUTH_COUNT_DEFAULT
    assert normalizeDeauthCount("0") == DEAUTH_COUNT_DEFAULT
    assert normalizeDeauthCount("abc") == DEAUTH_COUNT_DEFAULT


def testRevealHiddenNetworksActualizaSoloLasOcultasRevelables(monkeypatch):
    import utilitis.recon as rc
    import utilitis.hiddenSsid as hs

    monkeypatch.setattr(rc, "announce", lambda *a, **k: None)

    llamadas = []

    def fakeReveal(iface, bssid, ch, deauthCount):
        llamadas.append(bssid)
        return "RedReal", "/captures/hidden.cap", True

    monkeypatch.setattr(hs, "revealEssid", fakeReveal)

    networks = [
        {"bssid": "AA:BB:CC:DD:EE:01", "ch": "6", "essid": "(Red Oculta)"},
        {"bssid": "AA:BB:CC:DD:EE:02", "ch": "11", "essid": "RedVisible"},
        # Canal no fijable (-1): debe saltarse.
        {"bssid": "AA:BB:CC:DD:EE:03", "ch": "-1", "essid": "(Red Oculta)"},
    ]
    rc._revealHiddenNetworks(networks, "wlan0mon", "5")

    # Solo se intenta revelar la oculta con canal valido.
    assert llamadas == ["AA:BB:CC:DD:EE:01"]
    assert networks[0]["essid"] == "RedReal"
    assert networks[1]["essid"] == "RedVisible"
    assert networks[2]["essid"] == "(Red Oculta)"


def testRevealHiddenNetworksMantieneOcultaSiNoSeRevela(monkeypatch):
    import utilitis.recon as rc
    import utilitis.hiddenSsid as hs

    monkeypatch.setattr(rc, "announce", lambda *a, **k: None)
    monkeypatch.setattr(hs, "revealEssid", lambda *a, **k: (None, None, False))

    networks = [{"bssid": "AA:BB:CC:DD:EE:01", "ch": "6", "essid": "(Red Oculta)"}]
    rc._revealHiddenNetworks(networks, "wlan0mon", "5")

    assert networks[0]["essid"] == "(Red Oculta)"
