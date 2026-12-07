#!/usr/bin/env python3
"""Utilidades compartidas para lanzar comandos en un terminal externo.

Robustez / problemas resueltos:

- Algunas versiones modernas de `gnome-terminal` ya no soportan `-e`.
- En varios emuladores (especialmente gnome-terminal) el proceso devuelto por
  `subprocess.Popen([...])` puede terminar casi inmediatamente, aunque el
  comando real siga ejecutandose dentro del terminal. Esto rompia flujos donde
  necesitamos poder detener `airodump-ng` y luego leer el CSV generado.

Para solucionarlo, el comando real se ejecuta dentro de un wrapper `bash -c`
que escribe su PID (lider de grupo) en un fichero temporal. Desde Python,
terminamos el *grupo de procesos* de ese PID (killpg) para detener el comando.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from typing import Optional


terminalCandidates = [
    # xterm suele ser el mas "simple" y fiable.
    "xterm",
    "x-terminal-emulator",
    "mate-terminal",
    "gnome-terminal",
    "xfce4-terminal",
    "konsole",
    "lxterminal",
]


def getTerminal() -> Optional[str]:
    """Devuelve el primer emulador de terminal disponible, o None."""
    return next((t for t in terminalCandidates if shutil.which(t)), None)


def _buildWrappedCmd(title: str, innerCmd: str, keepOpen: bool, pidFile: str) -> str:
    """Construye un comando bash robusto."""
    setTitle = f"printf '\\033]0;{title}\\007'"
    resize = "printf '\\033[8;30;100t'"
    quotedPid = pidFile.replace("'", "'\\\\''")

    # Guardamos PID y aseguramos limpieza aunque se reciba señal.
    pre = (
        f"{setTitle}; {resize}; "
        f"echo $$ > '{quotedPid}'; "
        f"trap \"rm -f '{quotedPid}'\" EXIT INT TERM HUP; "
    )

    # Si keepOpen=True dejamos una shell al finalizar.
    post = f"; rm -f '{quotedPid}'" + ("; exec bash" if keepOpen else "")
    return f"{pre}{innerCmd}{post}"


def _terminalArgs(terminal: str, title: str, wrappedCmd: str) -> list[str]:
    """Devuelve argv para lanzar bash -c <wrappedCmd> en el terminal."""
    if terminal == "gnome-terminal":
        return [terminal, "--title", title, "--", "bash", "-c", wrappedCmd]
    if terminal == "mate-terminal":
        return [terminal, "--title", title, "--", "bash", "-c", wrappedCmd]
    if terminal == "xfce4-terminal":
        return [terminal, "--title", title, "-x", "bash", "-c", wrappedCmd]
    if terminal == "konsole":
        return [terminal, "-p", f"tabtitle={title}", "-e", "bash", "-c", wrappedCmd]
    if terminal == "lxterminal":
        return [terminal, "-t", title, "-e", "bash", "-c", wrappedCmd]
    if terminal == "xterm":
        return [terminal, "-T", title, "-geometry", "100x30", "-e", "bash", "-c", wrappedCmd]

    return [terminal, "-T", title, "-e", "bash", "-c", wrappedCmd]


@dataclass
class TerminalProcess:
    """Controlador con API compatible: terminate() y wait(timeout=...)."""

    popen: subprocess.Popen
    pidFile: str

    def _readPid(self) -> Optional[int]:
        try:
            raw = open(self.pidFile, "r", encoding="utf-8").read().strip()
            return int(raw) if raw.isdigit() else None
        except Exception:
            return None

    def terminate(self):
        pid = self._readPid()
        if pid and os.name == "posix":
            try:
                os.killpg(pid, signal.SIGTERM)
                return
            except Exception:
                try:
                    os.kill(pid, signal.SIGTERM)
                    return
                except Exception:
                    pass

        try:
            self.popen.terminate()
        except Exception:
            pass

    def send_sigint(self):
        pid = self._readPid()
        if pid and os.name == "posix":
            try:
                os.killpg(pid, signal.SIGINT)
                return
            except Exception:
                try:
                    os.kill(pid, signal.SIGINT)
                    return
                except Exception:
                    pass

        try:
            self.popen.send_signal(signal.SIGINT)
        except Exception:
            pass

    def wait(self, timeout: Optional[float] = None):
        start = time.time()
        while True:
            if timeout is not None and (time.time() - start) > timeout:
                raise TimeoutError("Timeout esperando a que termine el proceso")

            pid = self._readPid()
            if pid is None:
                return 0

            if os.name == "posix":
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    return 0
                except Exception:
                    return 0

            time.sleep(0.2)


def launchInTerminal(title: str, innerCmd: str, keepOpen: bool = False):
    """Lanza innerCmd en un terminal externo.

    Devuelve un objeto con API `terminate()` / `wait(timeout=...)`, o None si no
    hay terminal compatible.
    """
    if os.name == "posix":
        # Si no hay entorno grafico, cualquier terminal externo fallara.
        if not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
            print("No hay entorno grafico (DISPLAY/WAYLAND_DISPLAY).")
            print("No se puede abrir un terminal externo; se usara la consola actual.")
            return None

    terminal = getTerminal()
    if not terminal:
        print("No se encontro un terminal compatible.")
        return None

    pidFile = os.path.join(
        tempfile.gettempdir(),
        f"aircrackmanager_term_{os.getpid()}_{int(time.time() * 1000)}.pid",
    )
    wrappedCmd = _buildWrappedCmd(title, innerCmd, keepOpen, pidFile)
    argv = _terminalArgs(terminal, title, wrappedCmd)
    try:
        proc = subprocess.Popen(argv, start_new_session=True)
    except Exception as e:
        print(f"No se pudo lanzar el terminal externo ({terminal}): {e}")
        return None

    # En algunos casos (DISPLAY incorrecto, permisos, etc.) el terminal se cierra
    # inmediatamente. Lo detectamos para poder hacer fallback.
    time.sleep(0.3)
    if proc.poll() is not None:
        print("El terminal externo no pudo abrirse (se cerro inmediatamente).")
        print("Se usara la consola actual como alternativa.")
        return None

    return TerminalProcess(proc, pidFile)
