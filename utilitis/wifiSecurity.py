#!/usr/bin/env python3
"""Clasificacion del modo de seguridad de una red a partir del escaneo.

Interpreta los campos crudos de airodump-ng (privacy, cipher, authentication)
y los traduce a un perfil util para el resto de modulos: tipo de cifrado,
si es WPA3-SAE, si esta en modo transicion (WPA2+WPA3), si es Enterprise
(EAP/MGT) y si el material es crackeable offline de forma realista.

El objetivo es informar con honestidad: WPA3-SAE no se crackea offline como
WPA2-PSK, y lo relevante en esos casos es detectar el modo transicion (donde
un cliente puede degradarse a WPA2) o la superficie Enterprise.
"""

from __future__ import annotations

from typing import Optional


# Modos de seguridad normalizados que expone este modulo.
MODE_OPEN = "OPEN"
MODE_WEP = "WEP"
MODE_WPA = "WPA"
MODE_WPA2 = "WPA2"
MODE_WPA3 = "WPA3"
MODE_WPA2_WPA3 = "WPA2/WPA3"
MODE_ENTERPRISE = "ENTERPRISE"
MODE_UNKNOWN = "DESCONOCIDO"


class SecurityProfile:
    """Perfil de seguridad interpretado de una red WiFi.

    Attributes:
        mode: Modo normalizado (una de las constantes MODE_*).
        cipher: Cifrado observado (CCMP, TKIP, WEP, ...), en mayusculas.
        isWpa3: True si la red anuncia WPA3-SAE.
        isTransition: True si coexisten WPA2-PSK y WPA3-SAE (modo mixto).
        isEnterprise: True si usa autenticacion Enterprise (EAP/MGT).
        offlineCrackable: True si el modo admite cracking offline realista
            (handshake/PMKID contra diccionario). WPA3-SAE puro es False.
        notes: Observaciones legibles para informes o recomendaciones.
    """

    def __init__(
        self,
        mode: str,
        cipher: str,
        isWpa3: bool,
        isTransition: bool,
        isEnterprise: bool,
        offlineCrackable: bool,
        notes: Optional[list[str]] = None,
    ) -> None:
        self.mode = mode
        self.cipher = cipher
        self.isWpa3 = isWpa3
        self.isTransition = isTransition
        self.isEnterprise = isEnterprise
        self.offlineCrackable = offlineCrackable
        self.notes = notes or []

    def label(self) -> str:
        """Devuelve una etiqueta corta del modo para tablas/paneles."""
        parts = [self.mode]
        if self.cipher and self.cipher not in (self.mode, "WEP"):
            parts.append(self.cipher)
        if self.isEnterprise:
            parts.append("EAP")
        return " ".join(parts)

    # Puntuacion base por modo de seguridad (0 = peor, 100 = mejor). Es una guia
    # defensiva aproximada para priorizar que redes endurecer antes, no una
    # metrica formal.
    _BASE_SCORE = {
        MODE_OPEN: 5,
        MODE_WEP: 10,
        MODE_WPA: 35,
        MODE_WPA2: 70,
        MODE_WPA2_WPA3: 85,
        MODE_WPA3: 95,
        MODE_UNKNOWN: 50,
    }

    def securityScore(self) -> int:
        """Calcula una puntuacion defensiva aproximada de la red (0-100).

        Parte de una base por modo y la ajusta por el cifrado y el tipo de
        autenticacion: TKIP penaliza y WPA3-SAE o Enterprise suman. El objetivo
        es orientar el endurecimiento, no medir con precision.

        Returns:
            Entero entre 0 y 100; valores altos indican mejor postura.

        Example:
            >>> classifySecurity({"privacy": "WEP"}).securityScore()
            10
        """
        score = self._BASE_SCORE.get(self.mode, 50)
        if self.cipher == "TKIP":
            score -= 15
        if self.isWpa3:
            score += 5
        if self.isEnterprise:
            score += 5
        # El modo transicion deja una via de degradacion a WPA2.
        if self.isTransition:
            score -= 5
        return max(0, min(100, score))


def _norm(value: Optional[str]) -> str:
    return (value or "").strip().upper()


def classifySecurity(net: dict) -> SecurityProfile:
    """Clasifica el modo de seguridad de una red escaneada.

    Args:
        net: Diccionario de red tal y como lo produce el parser de airodump-ng
            (claves `privacy`, `cipher`, `auth`).

    Returns:
        SecurityProfile con el modo normalizado y los indicadores derivados.

    Example:
        >>> classifySecurity({"privacy": "WPA2 WPA3", "auth": "PSK SAE"}).isTransition
        True
    """
    privacy = _norm(net.get("privacy"))
    cipher = _norm(net.get("cipher"))
    auth = _norm(net.get("auth"))

    hasWpa3 = "WPA3" in privacy or "SAE" in auth
    hasWpa2 = "WPA2" in privacy
    hasWpa = "WPA" in privacy  # cubre WPA, WPA2 y WPA3 por prefijo
    isEnterprise = "MGT" in auth or "EAP" in auth or "802.1X" in auth or "1X" in auth

    notes: list[str] = []

    # Red abierta: sin privacidad declarada.
    if not privacy or privacy in ("OPN", "OPEN"):
        notes.append("Red abierta: trafico sin cifrar.")
        return SecurityProfile(MODE_OPEN, "", False, False, False, False, notes)

    if "WEP" in privacy:
        notes.append("WEP es inseguro y crackeable en minutos.")
        return SecurityProfile(MODE_WEP, "WEP", False, False, False, True, notes)

    # A partir de aqui es alguna variante WPA.
    isTransition = hasWpa3 and hasWpa2

    if isEnterprise:
        notes.append(
            "Enterprise (EAP): no hay PSK que crackear; la superficie es el "
            "challenge/response EAP via rogue RADIUS."
        )
        mode = MODE_WPA3 if hasWpa3 and not hasWpa2 else MODE_WPA2
        return SecurityProfile(mode, cipher or "CCMP", hasWpa3, isTransition, True, False, notes)

    if isTransition:
        notes.append(
            "Modo transicion WPA2/WPA3: un cliente compatible puede degradarse "
            "a WPA2-PSK, cuyo handshake si es crackeable offline."
        )
        return SecurityProfile(MODE_WPA2_WPA3, cipher or "CCMP", True, True, False, True, notes)

    if hasWpa3:
        notes.append(
            "WPA3-SAE: no es crackeable offline por diccionario como WPA2. "
            "Evita vender 'ataques WPA3' que en la practica son Dragonblood ya parcheado."
        )
        return SecurityProfile(MODE_WPA3, cipher or "CCMP", True, False, False, False, notes)

    if hasWpa2:
        return SecurityProfile(MODE_WPA2, cipher or "CCMP", False, False, False, True, notes)

    if hasWpa:
        notes.append("WPA (TKIP) es antiguo; su handshake es crackeable offline.")
        return SecurityProfile(MODE_WPA, cipher or "TKIP", False, False, False, True, notes)

    return SecurityProfile(MODE_UNKNOWN, cipher, False, False, False, False, notes)
