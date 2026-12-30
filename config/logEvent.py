# config/logEvent.py
"""Sistema de logs propio de AircrackManager.

API compatible con el uso previo:  logEvent("mensaje")
y ademas niveles:  logInfo / logOk / logWarn / logError / logDebug

Cada evento se escribe en el fichero de log con formato:
    2026-08-13T18:30:05 | INFO  | mensaje
y opcionalmente se muestra por consola con color segun el nivel.
"""

from pathlib import Path
from datetime import datetime

# --- Configuracion ---------------------------------------------------------

# Archivo de log por defecto: config/monitorLog.txt
defaultLogFile = Path(__file__).resolve().parent / "monitorLog.txt"
currentLogFile = defaultLogFile

# Si True, ademas de escribir en el fichero, muestra el evento por consola.
echoToConsole = False

# Niveles disponibles y su prioridad (mayor = mas importante).
LEVELS = {
    "DEBUG": 10,
    "INFO": 20,
    "OK": 25,
    "WARN": 30,
    "ERROR": 40,
}

# Solo se registran eventos con prioridad >= a este umbral.
minLevel = "DEBUG"

# Rotacion por tamaño: cuando el log supera maxBytes se renombra a .1, .2, ...
# conservando backupCount copias. Evita que monitorLog.txt crezca sin limite en
# auditorias largas, sin depender de logrotate ni de logging.handlers.
maxBytes = 1_000_000  # 1 MB
backupCount = 3

# Colores ANSI por nivel (para la salida por consola).
_COLORS = {
    "DEBUG": "\033[90m",   # gris
    "INFO": "\033[94m",    # azul
    "OK": "\033[92m",      # verde
    "WARN": "\033[93m",    # amarillo
    "ERROR": "\033[91m",   # rojo
}
_RESET = "\033[0m"


# --- Configuracion en tiempo de ejecucion ----------------------------------

def setLogFileName(fileName: str):
    """Cambia el fichero de log (relativo a la carpeta config/)."""
    global currentLogFile
    currentLogFile = Path(__file__).resolve().parent / fileName


def setConsoleEcho(enabled: bool):
    """Activa o desactiva el volcado por consola de cada evento."""
    global echoToConsole
    echoToConsole = bool(enabled)


def setMinLevel(level: str):
    """Fija el nivel minimo que se registra (DEBUG, INFO, OK, WARN, ERROR)."""
    global minLevel
    level = level.upper()
    if level in LEVELS:
        minLevel = level


def _rotateIfNeeded(logFile: Path):
    """Rota el fichero de log si supera maxBytes, conservando backupCount copias.

    El fichero actual pasa a .1, el .1 a .2, etc., y se descarta el mas antiguo.
    Nunca lanza: un fallo de rotacion no debe impedir registrar el evento.
    """
    if maxBytes is None or maxBytes <= 0:
        return
    try:
        if not logFile.exists() or logFile.stat().st_size < maxBytes:
            return
        # Elimina la copia mas antigua y desplaza el resto.
        oldest = logFile.with_name(f"{logFile.name}.{backupCount}")
        if oldest.exists():
            oldest.unlink()
        for i in range(backupCount - 1, 0, -1):
            src = logFile.with_name(f"{logFile.name}.{i}")
            if src.exists():
                src.rename(logFile.with_name(f"{logFile.name}.{i + 1}"))
        logFile.rename(logFile.with_name(f"{logFile.name}.1"))
    except Exception:
        pass


# --- Nucleo ----------------------------------------------------------------

def logEvent(eventMsg: str, level: str = "INFO"):
    """Registra un evento en el fichero de log (y por consola si esta activo).

    Nunca lanza excepciones: un fallo de log no debe tumbar la herramienta.
    """
    level = level.upper()
    if level not in LEVELS:
        level = "INFO"

    # Filtrado por nivel minimo.
    if LEVELS[level] < LEVELS.get(minLevel, 0):
        return

    timestamp = datetime.now().isoformat(timespec="seconds")
    line = f"{timestamp} | {level:<5} | {eventMsg}"

    try:
        currentLogFile.parent.mkdir(parents=True, exist_ok=True)
        _rotateIfNeeded(currentLogFile)
        with open(currentLogFile, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass

    if echoToConsole:
        color = _COLORS.get(level, "")
        print(f"{color}{line}{_RESET}")


# --- Atajos por nivel ------------------------------------------------------

def logDebug(eventMsg: str):
    logEvent(eventMsg, "DEBUG")


def logInfo(eventMsg: str):
    logEvent(eventMsg, "INFO")


def logOk(eventMsg: str):
    logEvent(eventMsg, "OK")


def logWarn(eventMsg: str):
    logEvent(eventMsg, "WARN")


def logError(eventMsg: str):
    logEvent(eventMsg, "ERROR")
