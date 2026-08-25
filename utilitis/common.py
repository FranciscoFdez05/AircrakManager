#!/usr/bin/env python3
"""Constantes y utilidades compartidas por los modulos de ataque."""

import shutil
import subprocess
from pathlib import Path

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


def capturesPath():
    """Devuelve el directorio de capturas, creandolo si no existe."""
    capturesDir.mkdir(parents=True, exist_ok=True)
    return capturesDir


def requireTools(*tools):
    """Comprueba que las herramientas del sistema esten en el PATH.

    Devuelve True si estan todas; si no, informa de las que faltan.
    """
    missing = [t for t in tools if not shutil.which(t)]
    if missing:
        print(f"{RED}[!] Faltan herramientas: {', '.join(missing)}{RESET}")
        print(f"{GRAY}    Revisa el README para las instrucciones de instalacion.{RESET}")
        return False
    return True


def toolInstalled(name):
    """True si el binario esta disponible en el PATH."""
    return shutil.which(name) is not None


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


def showDependencyPanel():
    """Muestra que herramientas conocidas estan instaladas."""
    print(f"\n{BOLD}Estado de dependencias{RESET}")
    print("-" * 50)
    for tool, desc in REQUIRED_TOOLS.items():
        if toolInstalled(tool):
            mark = f"{GREEN}[OK]{RESET}"
        else:
            mark = f"{RED}[--]{RESET}"
        print(f" {mark} {tool:<16} {GRAY}{desc}{RESET}")
    print("-" * 50)
    missing = [t for t in REQUIRED_TOOLS if not toolInstalled(t)]
    if missing:
        print(f"{YELLOW}[!] Faltan: {', '.join(missing)}{RESET}")
        print(f"{GRAY}    Instalables en Debian/Kali con apt (ver README).{RESET}")
    else:
        print(f"{GREEN}[+] Todas las herramientas conocidas estan disponibles.{RESET}")


def testInjection(iface):
    """Lanza aireplay-ng --test para comprobar inyeccion en la interfaz."""
    from utilitis.terminal import launchInTerminal
    if not requireTools("aireplay-ng"):
        return
    print(f"{YELLOW}[*] Probando inyeccion en {iface} (necesita un AP cercano)...{RESET}")
    launchInTerminal(
        "Test de inyeccion",
        f"aireplay-ng --test {iface}",
        keepOpen=True,
    )


def setChannel(iface, channel):
    """Fija el canal de la interfaz en modo monitor."""
    if not channel:
        return
    subprocess.run(
        ["iw", "dev", iface, "set", "channel", str(channel)],
        capture_output=True,
        text=True,
    )
