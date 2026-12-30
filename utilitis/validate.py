#!/usr/bin/env python3
"""Validacion real de capturas de handshake WPA/WPA2.

El recuento de ``airodump-ng`` (``WPA handshake: <bssid>``) es optimista: marca
el handshake en cuanto ve un par de mensajes EAPOL, que no siempre bastan para
crackear. Este modulo da un veredicto mas fiable combinando varias fuentes, de
mayor a menor confianza:

1. ``cowpatty -c`` : comprueba explicitamente si el .cap contiene un handshake
   completo y utilizable ("Collected all necessary data").
2. ``tshark``      : identifica los mensajes EAPOL del 4-way handshake; con
   M1+M2 o M2+M3 ya hay material crackeable.
3. ``aircrack-ng`` : respaldo historico (el que ya usaba la herramienta).

La logica de parseo es pura (sin tocar disco ni procesos) para poder testearla;
:func:`verifyHandshake` es el unico punto que ejecuta las herramientas.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from typing import Optional

from utilitis.common import toolInstalled

# aircrack-ng lista cada red como "WPA (N handshake)" o "N handshakes".
_AIRCRACK_RE = re.compile(r"\(?\s*(\d+)\s+handshake", re.IGNORECASE)

# cowpatty -c imprime esta frase cuando el handshake esta completo.
_COWPATTY_OK_RE = re.compile(r"[Cc]ollected all necessary data|[Vv]alid.*handshake")
_COWPATTY_BAD_RE = re.compile(r"[Nn]o valid handshakes|[Uu]nable to|does not contain")


def countHandshakesAircrack(stdout: str) -> int:
    """Devuelve el mayor recuento de handshakes que reporta aircrack-ng.

    Args:
        stdout: Salida de ``aircrack-ng <captura>``.

    Returns:
        El numero de handshakes mas alto encontrado, o 0 si no hay ninguno.
    """
    counts = [int(m) for m in _AIRCRACK_RE.findall(stdout or "")]
    return max(counts) if counts else 0


def cowpattyVerdict(stdout: str) -> Optional[bool]:
    """Interpreta la salida de ``cowpatty -c``.

    Args:
        stdout: Salida combinada (stdout+stderr) de cowpatty.

    Returns:
        True si confirma un handshake completo, False si lo niega
        explicitamente, None si no se puede determinar.
    """
    text = stdout or ""
    # El caso negativo se comprueba primero: frases como "No valid handshakes"
    # contienen "valid handshake" y enganarian al patron positivo.
    if _COWPATTY_BAD_RE.search(text):
        return False
    if _COWPATTY_OK_RE.search(text):
        return True
    return None


def countEapolTshark(stdout: str) -> int:
    """Cuenta los mensajes EAPOL del 4-way handshake en la salida de tshark.

    Se espera una linea por paquete EAPOL (filtro ``eapol``). El numero de
    mensajes distintos del handshake es lo que determina si hay material
    crackeable: con 2 mensajes adecuados (M1+M2 o M2+M3) ya suele bastar.

    Args:
        stdout: Salida de ``tshark -r <cap> -Y eapol``.

    Returns:
        Numero de lineas no vacias (paquetes EAPOL) de la salida.
    """
    return sum(1 for line in (stdout or "").splitlines() if line.strip())


def eapolMessageNumbers(stdout: str) -> list[int]:
    """Extrae los numeros de mensaje (1-4) del 4-way handshake.

    Ignora cualquier linea que no sea un numero de mensaje, como los avisos que
    tshark escribe por stderr al ejecutarse como root.

    Args:
        stdout: Salida de ``tshark -T fields -e wlan_rsna_eapol.keydes.msgnr``.

    Returns:
        Los numeros de mensaje encontrados, en orden y con repeticiones.
    """
    lines = (line.strip() for line in (stdout or "").splitlines())
    return [int(line) for line in lines if line in ("1", "2", "3", "4")]


def hasCrackableMessages(messages: list[int]) -> bool:
    """True si hay M2 junto a M1 o M3; un M1 repetido no sirve para crackear."""
    return 2 in messages and (1 in messages or 3 in messages)


@dataclass
class HandshakeReport:
    """Veredicto estructurado de la validacion de una captura."""

    valid: bool
    source: str
    detail: str
    eapolMessages: int = 0
    aircrackCount: int = 0
    toolsTried: list[str] = field(default_factory=list)

    def summary(self) -> str:
        """Resumen legible de una linea del veredicto."""
        state = "valido" if self.valid else "no concluyente"
        return f"handshake {state} (via {self.source}): {self.detail}"


def _run(cmd: list[str], timeout: float = 30) -> Optional[str]:
    """Ejecuta un comando corto de lectura y devuelve stdout+stderr, o None."""
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    return (res.stdout or "") + "\n" + (res.stderr or "")


def verifyHandshake(capFile: str, bssid: Optional[str] = None) -> HandshakeReport:
    """Valida si una captura contiene un handshake WPA/WPA2 crackeable.

    Combina cowpatty, tshark y aircrack-ng (las que haya instaladas) y emite un
    veredicto con la fuente mas fiable disponible.

    Args:
        capFile: Ruta al fichero .cap a validar.
        bssid: BSSID objetivo; si se conoce, tshark lo usa para acotar.

    Returns:
        Un :class:`HandshakeReport` con el veredicto y el detalle.
    """
    tried: list[str] = []

    # 1) cowpatty -c: la comprobacion mas directa de "handshake completo".
    if toolInstalled("cowpatty"):
        tried.append("cowpatty")
        # cowpatty no admite filtrar por BSSID; la captura ya viene acotada.
        out = _run(["cowpatty", "-c", "-r", capFile])
        verdict = cowpattyVerdict(out or "")
        if verdict is True:
            return HandshakeReport(
                True, "cowpatty", "handshake completo verificado", toolsTried=tried
            )
        if verdict is False:
            # cowpatty lo niega; seguimos probando por si acaso con tshark.
            pass

    # 2) tshark: identificar los mensajes EAPOL del 4-way handshake.
    if toolInstalled("tshark"):
        tried.append("tshark")
        filt = "eapol"
        if bssid:
            filt = f"eapol && (wlan.bssid == {bssid})"
        out = _run([
            "tshark", "-r", capFile, "-Y", filt,
            "-T", "fields", "-e", "wlan_rsna_eapol.keydes.msgnr",
        ])
        if out is not None:
            messages = eapolMessageNumbers(out)
            eapol = len(messages)
            if hasCrackableMessages(messages):
                return HandshakeReport(
                    True,
                    "tshark",
                    f"{eapol} mensajes EAPOL del 4-way handshake",
                    eapolMessages=eapol,
                    toolsTried=tried,
                )

    # 3) aircrack-ng: respaldo historico.
    if toolInstalled("aircrack-ng"):
        tried.append("aircrack-ng")
        out = _run(["aircrack-ng", capFile])
        if out is not None:
            count = countHandshakesAircrack(out)
            if count >= 1:
                return HandshakeReport(
                    True,
                    "aircrack-ng",
                    f"{count} handshake(s) detectados",
                    aircrackCount=count,
                    toolsTried=tried,
                )

    if not tried:
        return HandshakeReport(
            False,
            "ninguna",
            "no hay ninguna herramienta de validacion instalada "
            "(cowpatty / tshark / aircrack-ng)",
            toolsTried=tried,
        )
    return HandshakeReport(
        False,
        tried[-1],
        "no se detecto un handshake completo; captura de nuevo con clientes "
        "conectados",
        toolsTried=tried,
    )
