#!/usr/bin/env python3
"""Tests de utilidades de ataques que no lanzan procesos externos.

Se cubre la deteccion de handshakes a partir de la salida de aircrack-ng
(_HANDSHAKE_RE), que decide si una captura es valida tras la opcion 8. El
patron debe reconocer cualquier recuento mayor que cero y en distintos
formatos, y no dar un falso positivo cuando no hay handshakes.
"""

from utilitis.attacks import _HANDSHAKE_RE


def _detects(text: str) -> bool:
    return bool(_HANDSHAKE_RE.search(text))


def test_detects_single_handshake():
    assert _detects("  1   WPA (1 handshake)")


def test_detects_multiple_handshakes():
    # Antes solo se buscaba la cadena fija "1 handshake"; varios handshakes
    # (formato "N handshakes") se pasaban por alto.
    assert _detects("WPA (2 handshakes)")


def test_detects_tabular_format_without_parenthesis():
    assert _detects("00:11:22:33:44:55  WPA2  1 handshake")


def test_no_handshake_is_not_detected():
    assert not _detects("WPA (0 handshake)")
    assert not _detects("No networks found with a handshake")
    assert not _detects("")
