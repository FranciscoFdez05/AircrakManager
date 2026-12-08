#!/usr/bin/env python3
"""Tests de la resolucion de fabricante por OUI de common.py.

Se cubre el parseo del fichero OUI del IEEE, la resolucion del fabricante con
un diccionario inyectado (sin depender del fichero del sistema) y los casos
limite: MAC invalida, MAC aleatoria (localmente administrada) y recorte.
"""

import pytest

from utilitis.common import macVendor, parseOuiFile


_OUI_SAMPLE = """\
OUI/MAC-24                                              Organization
company_id                                             Organization
                                                       Address


00-1A-2B   (hex)\t\tAyecom Technology Co., Ltd.
001A2B     (base 16)\t\tAyecom Technology Co., Ltd.
\t\t\t\tSome Street

FC-FB-FB   (hex)\t\tCisco Systems, Inc
FCFBFB     (base 16)\t\tCisco Systems, Inc
"""


def testParseOuiFileExtraeSoloLineasHex():
    db = parseOuiFile(_OUI_SAMPLE.splitlines())
    assert db == {
        "001A2B": "Ayecom Technology Co., Ltd.",
        "FCFBFB": "Cisco Systems, Inc",
    }


@pytest.mark.parametrize(
    "mac,expected",
    [
        ("00:1A:2B:AA:BB:CC", "Ayecom Technology Co., Ltd."),
        ("fc:fb:fb:11:22:33", "Cisco Systems, Inc"),
        ("00-1A-2B-00-00-00", "Ayecom Technology Co., Ltd."),
    ],
)
def testMacVendorResuelveFabricanteConOuiConocido(mac, expected):
    db = {"001A2B": "Ayecom Technology Co., Ltd.", "FCFBFB": "Cisco Systems, Inc"}
    assert macVendor(mac, db=db) == expected


@pytest.mark.parametrize("mac", ["", None, "aa:bb", "zz:zz:zz:zz:zz:zz"])
def testMacVendorDevuelveVacioConMacInvalida(mac):
    assert macVendor(mac, db={}) == ""


def testMacVendorMarcaMacAleatoriaLocalmenteAdministrada():
    # El segundo bit menos significativo del primer octeto a 1 indica MAC
    # localmente administrada (aleatorizacion de privacidad). 0x02 => aleatoria.
    assert macVendor("02:11:22:33:44:55", db={}) == "(aleatoria)"
    assert macVendor("DA:A1:19:00:00:00", db={}) == "(aleatoria)"


def testMacVendorNoMarcaComoAleatoriaUnOuiUniversal():
    # 0x00 primer octeto: universalmente administrada; sin OUI conocido => "".
    assert macVendor("00:FF:FF:00:00:00", db={}) == ""


def testMacVendorRecortaConMaxLen():
    db = {"001A2B": "Ayecom Technology Co., Ltd."}
    out = macVendor("00:1A:2B:AA:BB:CC", maxLen=10, db=db)
    assert len(out) == 10
    assert out.endswith("…")
