#!/usr/bin/env python3
"""Deteccion defensiva: rogue AP / Evil Twin y tormentas de deauth.

Este modulo no ataca: analiza lo que hay en el aire para detectar indicios de
un ataque *contra* la red propia. Se usa desde los plugins defensivos
(``plugins/rogue_ap_detector.py`` y ``plugins/deauth_flood_detector.py``), pero
la logica de deteccion vive aqui, separada de la captura, para poder testearla
sin hardware.

Dos deteccciones:

- :func:`detectRogueAps`  : agrupa las redes vistas por ESSID y senala cuando un
  mismo nombre aparece con varios BSSID, con fabricantes (OUI) distintos o con
  cifrados incoherentes, patron tipico de un AP gemelo (Evil Twin).
- :func:`detectDeauthFlood`: a partir del recuento de tramas de deauth por
  emisor, senala los que superan un umbral por ventana de tiempo.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Iterable, Optional

from utilitis.common import macVendor


def _ouiOf(bssid: str) -> str:
    """Devuelve los 3 primeros octetos de un BSSID en forma 'AABBCC'."""
    hexing = "".join(c for c in (bssid or "") if c.isalnum())[:6]
    return hexing.upper()


@dataclass
class RogueAlert:
    """Indicio de posible AP gemelo para un ESSID concreto."""

    essid: str
    bssids: list[str]
    reasons: list[str] = field(default_factory=list)
    severity: str = "warn"

    def summary(self) -> str:
        """Resumen de una linea del indicio."""
        return f"[{self.severity.upper()}] '{self.essid}': {'; '.join(self.reasons)}"


def _normEssid(net: dict) -> str:
    return (net.get("essid") or "").strip()


def _security(net: dict) -> str:
    """Cadena de seguridad normalizada (privacy + cipher) para comparar."""
    parts = [
        (net.get("privacy") or "").strip().upper(),
        (net.get("cipher") or "").strip().upper(),
    ]
    return " ".join(p for p in parts if p)


def detectRogueAps(
    networks: Iterable[dict],
    *,
    knownBssids: Optional[Iterable[str]] = None,
) -> list[RogueAlert]:
    """Busca indicios de AP gemelo entre las redes observadas.

    Args:
        networks: Redes parseadas (dicts con ``essid``, ``bssid`` y opcional
            ``privacy``/``cipher``), tal como las produce el escaneo.
        knownBssids: BSSID legitimos conocidos (lista blanca). Si se indica,
            cualquier BSSID que publique un ESSID conocido sin estar en la lista
            eleva la severidad a "alert".

    Returns:
        Lista de :class:`RogueAlert`, una por ESSID sospechoso. Los ESSID
        ocultos o vacios se ignoran (no se pueden suplantar por nombre).
    """
    known = {b.strip().upper() for b in (knownBssids or []) if b}

    byEssid: dict[str, list[dict]] = defaultdict(list)
    for net in networks:
        essid = _normEssid(net)
        if not essid or essid.lower() in ("(red oculta)", "(hidden)", ""):
            continue
        byEssid[essid].append(net)

    alerts: list[RogueAlert] = []
    for essid, nets in byEssid.items():
        bssids = sorted({(n.get("bssid") or "").strip() for n in nets if n.get("bssid")})
        if len(bssids) < 2 and not known:
            continue

        reasons: list[str] = []
        severity = "warn"

        if len(bssids) >= 2:
            reasons.append(f"{len(bssids)} BSSID distintos con el mismo ESSID")
            vendors = {macVendor(b) or "?" for b in bssids}
            if len(vendors) >= 2:
                reasons.append("fabricantes (OUI) distintos: " + ", ".join(sorted(vendors)))
            securities = {_security(n) for n in nets if _security(n)}
            if len(securities) >= 2:
                reasons.append("cifrados incoherentes: " + ", ".join(sorted(securities)))

        if known:
            intruders = [b for b in bssids if b.upper() not in known]
            if intruders and any(b.upper() in known for b in bssids):
                reasons.append("BSSID no reconocido suplantando una red conocida: "
                               + ", ".join(intruders))
                severity = "alert"
            elif intruders and len(bssids) == 1:
                # ESSID conocido pero emitido solo por un BSSID desconocido.
                reasons.append("ESSID conocido emitido por BSSID no reconocido: "
                               + ", ".join(intruders))
                severity = "alert"

        if reasons:
            alerts.append(RogueAlert(essid, bssids, reasons, severity))

    # Primero las alertas mas graves.
    alerts.sort(key=lambda a: (a.severity != "alert", a.essid.lower()))
    return alerts


@dataclass
class DeauthAlert:
    """Emisor que supera el umbral de tramas de deauth observadas."""

    source: str
    count: int
    ratePerSec: float

    def summary(self) -> str:
        """Resumen de una linea del indicio."""
        return f"{self.source}: {self.count} deauth ({self.ratePerSec:.1f}/s)"


def detectDeauthFlood(
    counts: Counter | dict,
    windowSeconds: float,
    *,
    threshold: int = 30,
) -> list[DeauthAlert]:
    """Senala los emisores con una tasa de deauth sospechosamente alta.

    Un cliente normal no genera tramas de deauthentication de forma masiva;
    una rafaga sostenida es el patron de un ataque de deauth (por ejemplo para
    forzar un handshake o para denegar servicio).

    Args:
        counts: Recuento de tramas de deauth por emisor (``origen -> n``).
        windowSeconds: Duracion de la ventana de observacion, en segundos.
        threshold: Numero minimo de tramas en la ventana para considerarlo
            una tormenta.

    Returns:
        Lista de :class:`DeauthAlert` ordenada de mayor a menor recuento.
    """
    window = windowSeconds if windowSeconds and windowSeconds > 0 else 1.0
    alerts = [
        DeauthAlert(src, int(n), int(n) / window)
        for src, n in dict(counts).items()
        if src and int(n) >= threshold
    ]
    alerts.sort(key=lambda a: a.count, reverse=True)
    return alerts


def parseTsharkDeauthSources(stdout: str) -> Counter:
    """Cuenta tramas de deauth por emisor a partir de la salida de tshark.

    Se espera que cada linea contenga la direccion de origen (campo
    ``wlan.sa``), tal como la emite
    ``tshark -Y "wlan.fc.type_subtype==0x0c" -T fields -e wlan.sa``.

    Args:
        stdout: Salida de tshark con una direccion de origen por linea.

    Returns:
        Un ``Counter`` de ``origen -> numero de tramas``.
    """
    counter: Counter = Counter()
    for line in (stdout or "").splitlines():
        src = line.strip()
        if src:
            counter[src] += 1
    return counter
