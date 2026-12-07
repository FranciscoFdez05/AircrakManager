#!/usr/bin/env python3
"""Constantes y utilidades compartidas por los modulos.

Este modulo centraliza:
- Colores
- Rutas (captures/)
- Chequeo de dependencias
- Avisos robustos (pantalla + voz si hay TTS instalado)
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Iterable, Optional


baseDir = Path(__file__).resolve().parent.parent
capturesDir = baseDir / "captures"


# Colores ANSI
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
GRAY = "\033[90m"
BOLD = "\033[1m"
RESET = "\033[0m"


def capturesPath() -> Path:
    """Devuelve el directorio de capturas, creandolo si no existe."""
    capturesDir.mkdir(parents=True, exist_ok=True)
    return capturesDir


def toolInstalled(name: str) -> bool:
    """True si el binario esta disponible en el PATH."""
    return shutil.which(name) is not None


def _ttsCommand() -> Optional[list[str]]:
    """Devuelve el comando base de TTS disponible (si lo hay)."""
    # spd-say (speech-dispatcher) es bastante comun en Debian/Kali.
    if toolInstalled("spd-say"):
        return ["spd-say"]
    # espeak / espeak-ng
    if toolInstalled("espeak"):
        return ["espeak"]
    if toolInstalled("espeak-ng"):
        return ["espeak-ng"]
    return None


def speak(text: str):
    """Intenta decir el mensaje por voz si existe un TTS instalado."""
    try:
        cmd = _ttsCommand()
        if not cmd:
            return
        subprocess.Popen(
            cmd + [str(text)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass


def announce(
    msg: str,
    level: str = "INFO",
    say: Optional[bool] = None,
    log: bool = True,
):
    """Muestra un mensaje consistente, lo registra y opcionalmente lo dice."""
    level = (level or "INFO").upper()
    color = {
        "DEBUG": GRAY,
        "INFO": BLUE,
        "OK": GREEN,
        "WARN": YELLOW,
        "ERROR": RED,
    }.get(level, BLUE)

    prefix = {
        "DEBUG": "[*]",
        "INFO": "[*]",
        "OK": "[+]",
        "WARN": "[!]",
        "ERROR": "[!]",
    }.get(level, "[*]")

    print(f"{color}{prefix} {msg}{RESET}")

    if log:
        try:
            from config.logEvent import logEvent

            # Mapeo a niveles del logger.
            mapped = "INFO"
            if level in ("WARN", "WARNING"):
                mapped = "WARN"
            elif level == "ERROR":
                mapped = "ERROR"
            elif level == "OK":
                mapped = "OK"
            elif level == "DEBUG":
                mapped = "DEBUG"
            logEvent(msg, mapped)
        except Exception:
            pass

    if say is None:
        say = level in ("WARN", "ERROR")
    if say:
        speak(msg)


def requireTools(*tools: str) -> bool:
    """Comprueba que las herramientas del sistema esten en el PATH.

    Devuelve True si estan todas; si no, informa de las que faltan.
    """
    missing = [t for t in tools if not toolInstalled(t)]
    if missing:
        announce(f"Faltan herramientas: {', '.join(missing)}", level="ERROR")
        print(f"{GRAY}    Revisa el README para instrucciones de instalacion.{RESET}")
        return False
    return True


# Herramientas conocidas: binario -> para que se usa.
REQUIRED_TOOLS = {
    "airodump-ng": "Escaneo y captura",
    "aireplay-ng": "Deauth / inyeccion",
    "aircrack-ng": "Cracking WEP/WPA",
    "iw": "Gestion de interfaz",
    "ip": "Gestion de interfaz",
    "wash": "Escaneo WPS",
    "reaver": "Ataque WPS (Pixie/bruteforce)",
    "bully": "Ataque WPS (alternativo)",
    "hostapd": "Evil Twin (AP falso)",
    "dnsmasq": "Evil Twin (DHCP/DNS)",
    "hcxdumptool": "Captura PMKID",
    "hcxpcapngtool": "Conversion a hash 22000",
    "hashcat": "Cracking por GPU",
    "mdk4": "Pruebas de estres (beacon/DoS)",
    "macchanger": "Randomizar MAC",
}


# Dependencias esenciales para el flujo base (monitor + escaneo + handshake).
ESSENTIAL_TOOLS = (
    "iw",
    "ip",
    "airodump-ng",
    "aireplay-ng",
    "aircrack-ng",
)


# Mapeo herramienta -> paquete apt sugerido.
APT_PACKAGE_MAP = {
    # Suite aircrack-ng
    "airodump-ng": "aircrack-ng",
    "aireplay-ng": "aircrack-ng",
    "aircrack-ng": "aircrack-ng",
    # Base
    "iw": "iw",
    "ip": "iproute2",
    # WPS
    "wash": "reaver",
    "reaver": "reaver",
    "bully": "bully",
    # Evil twin
    "hostapd": "hostapd",
    "dnsmasq": "dnsmasq",
    # PMKID
    "hcxdumptool": "hcxdumptool",
    "hcxpcapngtool": "hcxtools",
    # Otros
    "hashcat": "hashcat",
    "mdk4": "mdk4",
    "macchanger": "macchanger",
    # Terminales (solo para abrir ventanas externas tipo airgeddon)
    "xterm": "xterm",
    "gnome-terminal": "gnome-terminal",
    "mate-terminal": "mate-terminal",
    "xfce4-terminal": "xfce4-terminal",
}


def terminalAvailable() -> bool:
    """True si hay algun emulador de terminal compatible en PATH."""
    candidates = (
        "xterm",
        "x-terminal-emulator",
        "gnome-terminal",
        "mate-terminal",
        "xfce4-terminal",
        "konsole",
        "lxterminal",
        "terminator",
    )
    return any(toolInstalled(t) for t in candidates)


def showDependencyPanel():
    """Muestra que herramientas conocidas estan instaladas."""
    print(f"\n{BOLD}Estado de dependencias{RESET}")
    print("-" * 50)
    for tool, desc in REQUIRED_TOOLS.items():
        mark = f"{GREEN}[OK]{RESET}" if toolInstalled(tool) else f"{RED}[--]{RESET}"
        print(f" {mark} {tool:<16} {GRAY}{desc}{RESET}")
    print("-" * 50)

    missing = [t for t in REQUIRED_TOOLS if not toolInstalled(t)]
    if missing:
        print(f"{YELLOW}[!] Faltan: {', '.join(missing)}{RESET}")
        print(f"{GRAY}    En Debian/Kali suelen instalarse con apt (ver README).{RESET}")
    else:
        print(f"{GREEN}[+] Todas las herramientas conocidas estan disponibles.{RESET}")


def _isDebianLike() -> bool:
    try:
        if toolInstalled("apt-get"):
            return True
        if Path("/etc/debian_version").exists():
            return True
    except Exception:
        pass
    return False


def _aptInstall(packages: Iterable[str]) -> bool:
    pkgs = [p for p in packages if p]
    if not pkgs:
        return True

    if not toolInstalled("apt-get"):
        announce("No se encontro apt-get; no puedo instalar automaticamente.", level="WARN")
        return False

    announce("Instalando dependencias con apt-get...", level="INFO", say=False)
    try:
        subprocess.run(["apt-get", "update"], check=False)
        res = subprocess.run(["apt-get", "install", "-y"] + pkgs, check=False)
        return res.returncode == 0
    except Exception as e:
        announce(f"Fallo ejecutando apt-get: {e}", level="ERROR")
        return False


def startupDependencyCheck(interactive: bool = True):
    """Chequea dependencias al iniciar y ofrece instalarlas si faltan."""
    # No tiene sentido fuera de Linux.
    if os.name != "posix":
        return

    missing = [t for t in REQUIRED_TOOLS if not toolInstalled(t)]

    # Terminal grafico recomendado (no esencial si usamos fallback en consola).
    if not terminalAvailable():
        announce(
            "No se encontro ningun terminal grafico compatible (xterm/gnome-terminal/etc).",
            level="WARN",
        )
        print(f"{GRAY}    Algunas opciones intentaran abrir ventanas externas; en ese caso se usara la consola actual.{RESET}")
        # Sugerimos instalar al menos xterm.
        missing.append("xterm")
    if not missing:
        return

    essentialMissing = [t for t in ESSENTIAL_TOOLS if t in missing]

    if essentialMissing:
        announce(
            "Faltan dependencias esenciales para escaneo/monitor: "
            + ", ".join(essentialMissing),
            level="WARN",
        )
    else:
        announce("Faltan algunas dependencias opcionales.", level="WARN")

    showDependencyPanel()

    # Instalacion estilo airgeddon: solo si es Debian-like y modo interactivo.
    if not interactive:
        return
    if not _isDebianLike():
        print(f"{GRAY}[*] Instalacion automatica solo soportada para apt (Debian/Kali).{RESET}")
        return

    # Paquetes recomendados segun herramientas faltantes.
    packages = sorted({APT_PACKAGE_MAP.get(t, t) for t in missing if APT_PACKAGE_MAP.get(t, t)})
    print(f"\n{BOLD}Paquetes apt recomendados:{RESET} {', '.join(packages)}")
    ans = input("\n¿Quieres instalarlos ahora con apt-get? (s/n): ").strip().lower()
    if ans not in ("s", "y"):
        announce("Instalacion omitida por el usuario.", level="INFO", say=False)
        return

    ok = _aptInstall(packages)
    if ok:
        announce("Instalacion finalizada. Re-chequeando dependencias...", level="OK", say=False)
    else:
        announce("La instalacion no termino correctamente. Revisa la salida de apt-get.", level="ERROR")

    time.sleep(1)
    showDependencyPanel()


def testInjection(iface: str):
    """Lanza aireplay-ng --test para comprobar inyeccion en la interfaz."""
    from utilitis.terminal import launchInTerminal

    if not requireTools("aireplay-ng"):
        return
    announce(f"Probando inyeccion en {iface} (necesita un AP cercano)...", level="INFO", say=False)
    launchInTerminal(
        "Test de inyeccion",
        f"aireplay-ng --test {iface}",
        keepOpen=True,
    )


def setChannel(iface: str, channel: str):
    """Fija el canal de la interfaz en modo monitor."""
    if not channel:
        return
    try:
        subprocess.run(
            ["iw", "dev", iface, "set", "channel", str(channel)],
            capture_output=True,
            text=True,
        )
    except Exception:
        # No es critico; muchos drivers cambian automaticamente.
        pass
