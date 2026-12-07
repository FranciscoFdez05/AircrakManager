#!/usr/bin/env python3
"""Tests de la puntuacion defensiva de SecurityProfile.

Comprueban que la clasificacion y el score ordenan los modos de seguridad de
peor a mejor y que los ajustes por cifrado/transicion se aplican.
"""

from utilitis.wifiSecurity import classifySecurity


def _score(net):
    return classifySecurity(net).securityScore()


def testScoreOrdenaModosDePeorAMejor():
    openScore = _score({"privacy": "OPN"})
    wepScore = _score({"privacy": "WEP"})
    wpa2Score = _score({"privacy": "WPA2", "cipher": "CCMP", "auth": "PSK"})
    wpa3Score = _score({"privacy": "WPA3", "auth": "SAE", "cipher": "CCMP"})

    assert openScore < wepScore < wpa2Score < wpa3Score


def testScoreEstaEnRango0a100():
    for privacy in ("OPN", "WEP", "WPA", "WPA2", "WPA3"):
        value = _score({"privacy": privacy})
        assert 0 <= value <= 100


def testTkipPenalizaFrenteACcmp():
    tkip = _score({"privacy": "WPA2", "cipher": "TKIP", "auth": "PSK"})
    ccmp = _score({"privacy": "WPA2", "cipher": "CCMP", "auth": "PSK"})
    assert tkip < ccmp


def testTransicionPenalizaFrenteAWpa3Puro():
    transition = _score({"privacy": "WPA2 WPA3", "auth": "PSK SAE", "cipher": "CCMP"})
    wpa3 = _score({"privacy": "WPA3", "auth": "SAE", "cipher": "CCMP"})
    assert transition < wpa3
