#!/usr/bin/env python3

"""Precheck/diagnostico tipo airgeddon (defensivo).

Objetivo:
- Detectar dependencias faltantes y prerequisitos comunes.
- Explicar claramente por que una opcion fallaria (sin ejecutarla).
- Modo "headless": avisar si no hay entorno grafico para abrir ventanas.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from datetime import datetime
from pathlib import Path

from utilitis.activeDisable import getMonitorIfaces, isMonitorActive, loadMonitorIface
from utilitis.common import (
    GRAY,
    RESET,
    announce,
    startupDependencyCheck,
    terminalAvailable,
    toolInstalled,
    ESSENTIAL_TOOLS,
)


def _hasGui() -> bool:
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def _isRoot() -> bool:
    try:
        return hasattr(os, "geteuid") and os.geteuid() == 0
    except Exception:
        return False


def _cmdExists(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def runPrecheck(interactive: bool = True):
    """Ejecuta el precheck y muestra un resumen en pantalla."""
    announce("Ejecutando diagnostico del entorno...", level="INFO", say=False)

    # 1) OS
    if platform.system() != "Linux":
        announce(f"Sistema no soportado: {platform.system()} (solo Linux)", level="ERROR")
        return

    # 2) Root
    if not _isRoot():
        announce("No estas ejecutando como root. Algunas funciones fallaran.", level="WARN")
        print(f"{GRAY}    Sugerencia: ejecuta con sudo.{RESET}")

    # 3) Dependencias (con instalacion si procede)
    try:
        startupDependencyCheck(interactive=interactive)
    except Exception:
        pass

    # 4) GUI / terminal
    if not _hasGui():
        announce("No se detecta entorno grafico (DISPLAY/WAYLAND).", level="WARN")
        print(f"{GRAY}    Los escaneos se ejecutaran en modo headless/por tiempo.{RESET}")
    elif not terminalAvailable():
        announce("No se encontro un emulador de terminal grafico.", level="WARN")
        print(f"{GRAY}    Instala por ejemplo: xterm / gnome-terminal.{RESET}")

    # 5) Interfaz monitor
    iface = loadMonitorIface()
    if not iface:
        announce("No hay interfaz guardada en config/monitorIface.txt.", level="WARN")
    else:
        if isMonitorActive():
            announce(f"Interfaz monitor activa: {iface}", level="OK", say=False)
        else:
            announce(f"Interfaz registrada ({iface}) pero NO esta en modo monitor.", level="WARN")
            print(f"{GRAY}    Repite la opcion 1 (activar monitor).{RESET}")

    # 6) Enumeracion de interfaces (iw)
    ifaces = getMonitorIfaces()
    if ifaces:
        print(f"\n{GRAY}Interfaces detectadas (iw dev):{RESET}")
        for name, t in ifaces:
            print(f"  - {name}: {t}")
    else:
        announce("No se pudieron listar interfaces (iw dev).", level="WARN")

    # 7) Chequeos rapidos de comandos base
    missingEssential = [t for t in ESSENTIAL_TOOLS if not toolInstalled(t)]
    if missingEssential:
        announce("Faltan herramientas esenciales: " + ", ".join(missingEssential), level="ERROR")

    # 8) Directorios
    base = Path(__file__).resolve().parent.parent
    captures = base / "captures"
    try:
        captures.mkdir(parents=True, exist_ok=True)
        test = captures / f".write_test_{os.getpid()}"
        test.write_text("ok", encoding="utf-8")
        test.unlink(missing_ok=True)
        announce(f"Directorio capturas OK: {captures}", level="OK", say=False)
    except Exception as e:
        announce(f"No se puede escribir en captures/: {e}", level="ERROR")

    print(f"\n{GRAY}Timestamp: {datetime.now().isoformat(timespec='seconds')}{RESET}")
    announce("Diagnostico finalizado.", level="OK", say=False)
