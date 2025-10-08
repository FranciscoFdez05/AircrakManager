#!/usr/bin/env python3

import subprocess
import shutil
from pathlib import Path

# Archivo donde está la interfaz guardada
stateFile = Path(__file__).resolve().parent.parent / "config" / "monitorIface.txt"

# Terminales candidatas (ordenadas por preferencia)
terminalCandidates = ["x-terminal-emulator", "gnome-terminal", "xfce4-terminal"]

def loadMonitorIface():
    # Lee la interfaz guardada o devuelve None
    return stateFile.read_text().strip() if stateFile.exists() else None

def showNetworks():
    iface = loadMonitorIface()
    if not iface:
        print("No hay interfaz guardada en config/monitorIface.txt")
        return

    # comando a ejecutar en la nueva terminal
    cmd = f"sudo airodump-ng {iface}"

    # busca un emulador disponible
    terminal = None
    for t in terminalCandidates:
        if shutil.which(t):
            terminal = t
            break

    if not terminal:
        print("No se encontró emulador de terminal (x-terminal-emulator/gnome-terminal/xfce4-terminal).")
        return

    # prepara el lanzamiento simple y desvinculado
    try:
        if terminal == "gnome-terminal":
            fullCmd = [terminal, "--", "bash", "-c", cmd]
        else:
            fullCmd = [terminal, "-e", f"bash -c '{cmd}; exec bash'"]

        # start_new_session para desvincular y DEVNULL para no mostrar mensajes Qt en la terminal actual
        subprocess.Popen(fullCmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)
        print(f"airodump-ng lanzado en nueva terminal con interfaz {iface}")
    except Exception as e:
        print(f"Error al lanzar la terminal: {e}")
