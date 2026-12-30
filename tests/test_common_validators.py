#!/usr/bin/env python3
"""Tests de los validadores de entrada y del escapado de shell de common.py.

Estos valores acaban interpolados en comandos que se ejecutan como root via
`bash -c`, por lo que la validacion es la primera linea de defensa frente a
inyeccion de comandos. Se cubren casos normales y casos limite (inyeccion,
rango, formato).
"""

import shlex

import pytest

from utilitis.common import (
    isValidBssid,
    isValidChannel,
    isValidIface,
    isValidMac,
    shQuote,
)


@pytest.mark.parametrize(
    "value",
    [
        "aa:bb:cc:dd:ee:ff",
        "AA:BB:CC:DD:EE:FF",
        "00:11:22:33:44:55",
        "  00:11:22:33:44:55  ",
    ],
)
def testIsValidMacAceptaMacsCorrectas(value):
    assert isValidMac(value) is True
    assert isValidBssid(value) is True


@pytest.mark.parametrize(
    "value",
    [
        "",
        None,
        "aa:bb:cc:dd:ee",
        "aa:bb:cc:dd:ee:ff:00",
        "gg:bb:cc:dd:ee:ff",
        "aa-bb-cc-dd-ee-ff",
        "aa:bb:cc:dd:ee:ff; rm -rf /",
        "$(reboot)",
    ],
)
def testIsValidMacRechazaMacsInvalidasEInyeccion(value):
    assert isValidMac(value) is False
    assert isValidBssid(value) is False


@pytest.mark.parametrize("value", ["1", "6", "11", "36", "100", "196", "197", "233", "  11 "])
def testIsValidChannelAceptaCanalesEnRango(value):
    # El rango llega a 233 para cubrir la banda de 6 GHz (WiFi 6E).
    assert isValidChannel(value) is True


@pytest.mark.parametrize("value", ["0", "-1", "234", "999", "abc", "", None, "6; ls", "11 && id"])
def testIsValidChannelRechazaFueraDeRangoYNoNumericos(value):
    assert isValidChannel(value) is False


@pytest.mark.parametrize("value", ["wlan0", "wlan0mon", "wlp3s0", "eth0", "a"])
def testIsValidIfaceAceptaNombresValidos(value):
    assert isValidIface(value) is True


@pytest.mark.parametrize(
    "value",
    [
        "",
        None,
        "wlan0; rm -rf /",
        "wlan 0",
        "../eth0",
        "wlan0/..",
        "$(id)",
        "a" * 16,
    ],
)
def testIsValidIfaceRechazaNombresInvalidosEInyeccion(value):
    assert isValidIface(value) is False


@pytest.mark.parametrize(
    "value",
    [
        "/usr/share/wordlists/rockyou.txt",
        "/ruta con espacios/a.cap",
        "archivo'con'comillas.cap",
        "x; rm -rf /",
        "$(reboot)",
    ],
)
def testShQuoteProduceTokenUnicoSeguro(value):
    quoted = shQuote(value)
    # Al volver a parsear con el shell debe dar exactamente el valor original,
    # es decir, un unico token sin interpretar metacaracteres.
    assert shlex.split(quoted) == [value]
