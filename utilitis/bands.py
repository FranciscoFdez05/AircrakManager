#!/usr/bin/env python3
"""Clasificacion de bandas WiFi (2.4 / 5 / 6 GHz) y soporte de escaneo.

WiFi 6E incorpora la banda de 6 GHz, cuya numeracion de canales (1, 5, 9, ...,
233) se solapa con la de 2.4 GHz, de modo que a partir del numero de canal solo
no siempre se puede distinguir la banda. Por eso aqui se ofrecen dos funciones:

- :func:`freqToBand`, exacta, a partir de la frecuencia en MHz (lo ideal; es lo
  que reporta ``iw`` y las versiones recientes de ``airodump-ng``).
- :func:`channelToBand`, una heuristica a partir del numero de canal para los
  casos en que solo se dispone de el, con el 6 GHz marcado como ambiguo.

Tambien centraliza el flag ``--band`` de ``airodump-ng`` para poder escanear
5 GHz, que de otro modo quedaria fuera del escaneo por defecto (2.4 GHz). Ese
flag no recorre los canales de 6 GHz.
"""

from __future__ import annotations

from typing import Optional

BAND_24 = "2.4 GHz"
BAND_5 = "5 GHz"
BAND_6 = "6 GHz"
BAND_UNKNOWN = "?"


def freqToBand(mhz: object) -> str:
    """Devuelve la banda a partir de la frecuencia central en MHz.

    Es el metodo fiable: cada banda ocupa un rango de frecuencias disjunto.

    Args:
        mhz: Frecuencia en MHz (int, str o None).

    Returns:
        Una de las constantes ``BAND_24`` / ``BAND_5`` / ``BAND_6``, o
        ``BAND_UNKNOWN`` si el valor no es una frecuencia WiFi conocida.
    """
    try:
        value = int(str(mhz).strip())
    except (TypeError, ValueError):
        return BAND_UNKNOWN
    if 2400 <= value <= 2500:
        return BAND_24
    if 4900 <= value <= 5895:
        return BAND_5
    if 5925 <= value <= 7125:
        return BAND_6
    return BAND_UNKNOWN


def channelToBand(channel: object) -> str:
    """Heuristica de banda a partir del numero de canal.

    El 2.4 GHz usa 1-14 y el 5 GHz 32-177. El 6 GHz reutiliza numeros que se
    solapan con el 2.4 GHz, asi que desde el canal solo no se puede afirmar; se
    etiqueta como ambiguo (``"2.4/6 GHz"``) para no dar una banda incorrecta por
    certeza. Para distinguirlo con seguridad hay que usar :func:`freqToBand`.

    Args:
        channel: Numero de canal (int, str o None).

    Returns:
        Etiqueta de banda; ``BAND_UNKNOWN`` si el canal no es valido.
    """
    try:
        ch = int(str(channel).strip())
    except (TypeError, ValueError):
        return BAND_UNKNOWN
    if ch <= 0:
        return BAND_UNKNOWN
    if 1 <= ch <= 14:
        return "2.4/6 GHz"
    if 32 <= ch <= 177:
        return BAND_5
    if 178 <= ch <= 233:
        return BAND_6
    return BAND_UNKNOWN


def isSixGhzCapableChannel(channel: object) -> bool:
    """True si el canal puede pertenecer a la banda de 6 GHz."""
    band = channelToBand(channel)
    return band in (BAND_6, "2.4/6 GHz")


# Opciones de banda ofrecidas al usuario -> flag de airodump-ng.
# airodump-ng acepta letras combinadas en --band: a = 5 GHz, b/g = 2.4 GHz.
_BAND_FLAGS = {
    "1": ("Todas (2.4 + 5 GHz)", "abg"),
    "2": ("Solo 2.4 GHz", "bg"),
    "3": ("Solo 5 GHz", "a"),
}


def bandScanFlag(choice: str) -> Optional[str]:
    """Traduce la eleccion del menu de banda al valor de ``--band``.

    Args:
        choice: Clave elegida ("1", "2" o "3").

    Returns:
        El valor para ``airodump-ng --band``, o None si la eleccion no es
        valida (en cuyo caso conviene no pasar ``--band`` y dejar el defecto).
    """
    entry = _BAND_FLAGS.get(str(choice).strip())
    return entry[1] if entry else None


def bandMenuOptions() -> list[tuple[str, str]]:
    """Devuelve las opciones de banda como pares (clave, etiqueta) ordenados."""
    return [(key, label) for key, (label, _flag) in sorted(_BAND_FLAGS.items())]
