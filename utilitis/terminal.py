#!/usr/bin/env python3
"""Utilidades compartidas para lanzar comandos en un terminal externo."""

import shutil
import subprocess

# Emuladores de terminal soportados, en orden de preferencia.
terminalCandidates = [
    "x-terminal-emulator",
    "mate-terminal",
    "gnome-terminal",
    "xfce4-terminal",
]


def getTerminal():
    """Devuelve el primer emulador de terminal disponible, o None."""
    return next((t for t in terminalCandidates if shutil.which(t)), None)


def buildTerminalCmd(title, innerCmd):
    """Construye un comando que fija el titulo/tamano y ejecuta innerCmd."""
    return (
        f"printf '\\033]0;{title}\\007'; "
        "printf '\\033[8;30;100t'; "
        f"{innerCmd}"
    )


def launchInTerminal(title, innerCmd, keepOpen=False):
    """Lanza innerCmd en un terminal externo.

    Devuelve el proceso Popen, o None si no hay terminal disponible.
    Si keepOpen es True, el terminal permanece abierto tras terminar.
    """
    terminal = getTerminal()
    if not terminal:
        print("No se encontro un terminal compatible.")
        return None

    cmd = buildTerminalCmd(title, innerCmd)
    if keepOpen:
        cmd = f"{cmd}; exec bash"

    return subprocess.Popen(
        [terminal, "-e", "bash", "-c", cmd],
        start_new_session=True,
    )
