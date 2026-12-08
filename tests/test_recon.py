#!/usr/bin/env python3
"""Tests del reconocimiento visual (parser, grafo y generacion del HTML).

El modulo recon reutiliza el mismo CSV de airodump-ng que el resto del
proyecto, pero conservando la asociacion cliente -> AP que necesita el grafo.
Se cubre el parseo (caso normal y descartes), la construccion del grafo
(enlaces, conteo de clientes y clientes con AP desconocido) y el escapado del
HTML, que es la parte sensible: el ESSID no esta bajo control de la herramienta
y no debe poder romper el <script> ni inyectar HTML en el informe.
"""

from utilitis.recon import (
    _parseReconCsv,
    _securityTier,
    buildReconGraph,
    buildReconHtml,
)


_AP_HEADER = (
    "BSSID, First time seen, Last time seen, channel, Speed, Privacy, "
    "Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key"
)
_ST_HEADER = "Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probes"


def _writeCsv(tmpPath, text: str) -> str:
    f = tmpPath / "recon-01.csv"
    f.write_text(text, encoding="utf-8")
    return str(f)


def _apRow(bssid, channel, power, essid, privacy="WPA2", cipher="CCMP", auth="PSK"):
    return (
        f"{bssid}, 2024-01-01 10:00:00, 2024-01-01 10:05:00, {channel}, 54, "
        f"{privacy}, {cipher}, {auth}, {power}, 100, 10, 0.0.0.0, {len(essid)}, {essid}, "
    )


def _stRow(mac, power, packets, bssid):
    return (
        f"{mac}, 2024-01-01 10:00:00, 2024-01-01 10:05:00, {power}, {packets}, {bssid}, "
    )


def testParseReconCsvAsociaClientesConSuAp(tmp_path):
    text = "\n".join([
        _AP_HEADER,
        _apRow("AA:BB:CC:DD:EE:01", 6, -45, "MiRed"),
        _apRow("AA:BB:CC:DD:EE:02", 11, -70, "OtraRed", privacy="WPA3"),
        "",
        _ST_HEADER,
        _stRow("11:22:33:44:55:66", -50, 25, "AA:BB:CC:DD:EE:01"),
        _stRow("77:88:99:AA:BB:CC", -60, 10, "AA:BB:CC:DD:EE:01"),
        _stRow("DE:AD:BE:EF:00:01", -40, 5, "AA:BB:CC:DD:EE:02"),
    ])
    networks, stations = _parseReconCsv(_writeCsv(tmp_path, text))

    assert len(networks) == 2
    assert len(stations) == 3
    # Cada estacion conserva el BSSID de su AP.
    primeros = [s for s in stations if s["bssid"] == "AA:BB:CC:DD:EE:01"]
    assert len(primeros) == 2
    assert primeros[0]["mac"] == "11:22:33:44:55:66"
    assert primeros[0]["pwr"] == "-50"
    assert primeros[0]["packets"] == "25"


def testParseReconCsvDescartaEstacionNoAsociada(tmp_path):
    text = "\n".join([
        _AP_HEADER,
        _apRow("AA:BB:CC:DD:EE:01", 6, -45, "MiRed"),
        "",
        _ST_HEADER,
        _stRow("11:22:33:44:55:66", -50, 25, "(not associated)"),
    ])
    networks, stations = _parseReconCsv(_writeCsv(tmp_path, text))
    assert len(networks) == 1
    assert stations == []


def testParseReconCsvFicheroInexistente(tmp_path, monkeypatch):
    import utilitis.recon as rc
    monkeypatch.setattr(rc, "announce", lambda *a, **k: None)
    networks, stations = _parseReconCsv(str(tmp_path / "no_existe.csv"))
    assert networks == []
    assert stations == []


def testBuildReconGraphEnlazaYCuentaClientes():
    networks = [
        {"bssid": "AA:BB:CC:DD:EE:01", "ch": "6", "pwr": "-45", "essid": "MiRed",
         "privacy": "WPA2", "cipher": "CCMP", "auth": "PSK"},
    ]
    stations = [
        {"mac": "11:22:33:44:55:66", "bssid": "AA:BB:CC:DD:EE:01", "pwr": "-50", "packets": "25"},
        {"mac": "77:88:99:AA:BB:CC", "bssid": "AA:BB:CC:DD:EE:01", "pwr": "-60", "packets": "10"},
    ]
    graph = buildReconGraph(networks, stations)

    aps = [n for n in graph["nodes"] if n["kind"] == "ap"]
    clients = [n for n in graph["nodes"] if n["kind"] == "client"]
    assert len(aps) == 1
    assert len(clients) == 2
    assert aps[0]["clients"] == 2
    assert len(graph["links"]) == 2
    assert all(l["target"] == "AA:BB:CC:DD:EE:01" for l in graph["links"])


def testBuildReconGraphOmiteClienteConApDesconocido():
    networks = [
        {"bssid": "AA:BB:CC:DD:EE:01", "ch": "6", "pwr": "-45", "essid": "MiRed"},
    ]
    stations = [
        {"mac": "11:22:33:44:55:66", "bssid": "FF:FF:FF:FF:FF:FF", "pwr": "-50", "packets": "25"},
    ]
    graph = buildReconGraph(networks, stations)

    assert [n for n in graph["nodes"] if n["kind"] == "client"] == []
    assert graph["links"] == []


def testSecurityTier():
    assert _securityTier({"privacy": "WPA3"}) == "wpa3"
    assert _securityTier({"privacy": "WPA2 WPA"}) == "wpa2"
    assert _securityTier({"privacy": "WPA"}) == "wpa"
    assert _securityTier({"privacy": "WEP"}) == "wep"
    assert _securityTier({"privacy": "OPN"}) == "open"
    assert _securityTier({}) == "unknown"


def testBuildReconHtmlEscapaEssidMalicioso():
    # Un ESSID con </script> y comillas no debe cerrar la etiqueta ni romper el
    # documento: los datos van como JSON con <, > y & escapados.
    networks = [
        {"bssid": "AA:BB:CC:DD:EE:01", "ch": "6", "pwr": "-45",
         "essid": "</script><img src=x onerror=alert(1)>", "privacy": "WPA2"},
    ]
    graph = buildReconGraph(networks, [])
    html = buildReconHtml(graph)

    assert "__RECON_DATA__" not in html
    # La carga util inyectada no contiene el cierre de script literal.
    assert "</script><img" not in html
    assert "\\u003c" in html
    # Sigue siendo un documento cerrado correctamente (un solo </script> final).
    assert html.count("</script>") == 1


def testBuildReconHtmlIncluyeConteos():
    networks = [{"bssid": "AA:BB:CC:DD:EE:01", "ch": "6", "pwr": "-45", "essid": "MiRed"}]
    stations = [{"mac": "11:22:33:44:55:66", "bssid": "AA:BB:CC:DD:EE:01", "pwr": "-50", "packets": "5"}]
    html = buildReconHtml(buildReconGraph(networks, stations))
    assert "MiRed" in html
    assert "11:22:33:44:55:66" in html
    assert "generated" in html
