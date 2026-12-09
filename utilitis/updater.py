#!/usr/bin/env python3
"""Logica de version y actualizacion del repositorio.

Esta herramienta se ejecuta en local en cada equipo desde un clon de git, asi
que este modulo resuelve dos cosas:

- Logica de version: compara la version local (SemVer) con la ultima publicada
  en GitHub (release o tag) para avisar de si hay una actualizacion disponible.
- Actualizacion del repositorio: actualiza el clon local con `git pull
  --ff-only` tras comprobar que es un repo git, que git esta instalado y que no
  hay cambios locales sin guardar.

No añade dependencias: usa solo la biblioteca estandar (`urllib`) para consultar
la API publica de GitHub. Toda llamada de red lleva timeout.

Decision de diseño: la version local la posee `AircrackManager.__version__` y se
pasa como argumento (inyeccion de dependencia). Asi este modulo no importa al
script principal (evita un import circular) y es testeable sin red ni git.
"""

from __future__ import annotations

import json
import re
import subprocess
import urllib.error
import urllib.request
from typing import Optional, Tuple

from utilitis.common import (
    BLUE,
    BOLD,
    GRAY,
    GREEN,
    RED,
    RESET,
    YELLOW,
    announce,
    baseDir,
    toolInstalled,
)

# --- Configuracion ---------------------------------------------------------

# Repositorio publico desde el que se comprueba e instala la actualizacion.
REPO_OWNER = "FranciscoFdez05"
REPO_NAME = "AircrakManager"
REPO_URL = f"https://github.com/{REPO_OWNER}/{REPO_NAME}.git"

_API_BASE = f"https://api.github.com/repos/{REPO_OWNER}/{REPO_NAME}"
GITHUB_API_LATEST_RELEASE = f"{_API_BASE}/releases/latest"
GITHUB_API_TAGS = f"{_API_BASE}/tags"

# Timeout de toda llamada de red, en segundos.
NETWORK_TIMEOUT = 10

# User-Agent generico: GitHub exige cabecera User-Agent y no debe filtrar datos
# personales del usuario ni del equipo.
_USER_AGENT = "AircrackManager-updater"

# Captura la parte X.Y.Z de una version SemVer, con prefijo 'v' opcional.
_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)")


# --- Logica de version -----------------------------------------------------

def parseVersion(text: str) -> Optional[Tuple[int, int, int]]:
    """Convierte una version SemVer en una tupla comparable (mayor, menor, parche).

    Ignora prefijos 'v' y sufijos de prerelease o build (por ejemplo
    '-rc1' o '+build'), quedandose solo con los tres numeros principales.

    Args:
        text: Version en texto, por ejemplo 'v1.2.3' o '1.2.3-rc1'.

    Returns:
        Tupla (mayor, menor, parche) o None si el texto no es SemVer.

    Example:
        >>> parseVersion("v1.4.0")
        (1, 4, 0)
    """
    if not text:
        return None
    match = _SEMVER_RE.match(text.strip())
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def compareVersions(local: str, remote: str) -> Optional[int]:
    """Compara dos versiones SemVer.

    Args:
        local: Version local.
        remote: Version remota.

    Returns:
        -1 si local < remote (hay actualizacion), 0 si son iguales, 1 si local
        > remote (local va por delante), o None si alguna no es SemVer valida.
    """
    localTuple = parseVersion(local)
    remoteTuple = parseVersion(remote)
    if localTuple is None or remoteTuple is None:
        return None
    if localTuple < remoteTuple:
        return -1
    if localTuple > remoteTuple:
        return 1
    return 0


def _httpGetJson(url: str):
    """Hace un GET a la API de GitHub y devuelve el JSON parseado, o None.

    Nunca lanza: cualquier fallo de red, timeout o respuesta no valida se
    traduce en None para que la comprobacion de version nunca tumbe la
    herramienta (puede ejecutarse sin conexion).
    """
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": _USER_AGENT,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=NETWORK_TIMEOUT) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        # URLError cubre HTTPError (p. ej. 404 si aun no hay releases).
        return None


def getRemoteVersion() -> Optional[str]:
    """Consulta la ultima version publicada en GitHub.

    Intenta primero la ultima release; si no hay releases publicadas, cae al
    listado de tags y toma la mayor que sea SemVer valida.

    Returns:
        La version remota en texto (por ejemplo 'v1.0.0'), o None si no se pudo
        determinar (sin conexion, sin releases ni tags, o respuesta no valida).
    """
    data = _httpGetJson(GITHUB_API_LATEST_RELEASE)
    if isinstance(data, dict):
        tag = data.get("tag_name")
        if tag and parseVersion(tag):
            return tag

    tags = _httpGetJson(GITHUB_API_TAGS)
    if isinstance(tags, list):
        names = [t.get("name") for t in tags if isinstance(t, dict)]
        valid = [name for name in names if name and parseVersion(name)]
        if valid:
            return max(valid, key=parseVersion)

    return None


def checkForUpdates(currentVersion: str) -> dict:
    """Comprueba si hay una version mas reciente en GitHub.

    Args:
        currentVersion: Version local (de `AircrackManager.__version__`).

    Returns:
        Diccionario con:
        - 'current': version local.
        - 'latest': version remota, o None si no se pudo determinar.
        - 'status': uno de 'update' (hay actualizacion), 'latest' (al dia),
          'ahead' (local por delante) o 'unknown' (no se pudo comprobar).
    """
    latest = getRemoteVersion()
    if latest is None:
        return {"current": currentVersion, "latest": None, "status": "unknown"}

    cmp = compareVersions(currentVersion, latest)
    if cmp is None:
        status = "unknown"
    elif cmp < 0:
        status = "update"
    elif cmp > 0:
        status = "ahead"
    else:
        status = "latest"
    return {"current": currentVersion, "latest": latest, "status": status}


# --- Estado y operaciones de git -------------------------------------------

def isGitRepo() -> bool:
    """True si el directorio de la herramienta es un clon de git."""
    return (baseDir / ".git").exists()


def hasGit() -> bool:
    """True si el binario `git` esta disponible en el PATH."""
    return toolInstalled("git")


def _git(*args: str, timeout: int = 60) -> Optional[subprocess.CompletedProcess]:
    """Ejecuta un comando git en el directorio de la herramienta.

    Returns:
        El CompletedProcess, o None si git no se pudo ejecutar o agoto el
        timeout. El llamante comprueba `returncode` para saber si fue bien.
    """
    try:
        return subprocess.run(
            ["git", *args],
            cwd=str(baseDir),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def gitCurrentBranch() -> Optional[str]:
    """Devuelve la rama actual del clon, o None si no se pudo determinar."""
    res = _git("rev-parse", "--abbrev-ref", "HEAD")
    if res is not None and res.returncode == 0:
        branch = res.stdout.strip()
        return branch or None
    return None


def gitHasLocalChanges() -> bool:
    """True si hay cambios locales sin guardar en el clon.

    Se usa para no pisar trabajo del usuario con un `git pull`. Ante la duda
    (si git falla) devuelve True para ser conservador.
    """
    res = _git("status", "--porcelain")
    if res is None or res.returncode != 0:
        return True
    return bool(res.stdout.strip())


def gitPull() -> Tuple[bool, str]:
    """Actualiza el clon local con `git pull --ff-only`.

    Se usa `--ff-only` para que la actualizacion nunca cree un merge ni reescriba
    historia: si el clon ha divergido del remoto, el pull falla y se avisa en
    lugar de tocar el trabajo local.

    Returns:
        Tupla (ok, salida) donde ok indica si el pull termino bien y salida es
        el texto combinado de stdout/stderr para mostrarlo al usuario.
    """
    res = _git("pull", "--ff-only")
    if res is None:
        return (False, "No se pudo ejecutar git (ausente o timeout agotado).")
    output = (res.stdout + res.stderr).strip()
    return (res.returncode == 0, output)


# --- Menu interactivo ------------------------------------------------------

def _statusLine(info: dict) -> str:
    """Construye la linea de estado de version a partir del dict de checkForUpdates."""
    current = info["current"]
    latest = info["latest"]
    status = info["status"]

    if status == "update":
        return (
            f"{YELLOW}[!] Hay una actualizacion disponible: "
            f"{current} -> {BOLD}{latest}{RESET}{YELLOW}.{RESET}"
        )
    if status == "latest":
        return f"{GREEN}[+] Estas en la ultima version ({current}).{RESET}"
    if status == "ahead":
        return (
            f"{GRAY}[*] Tu version local ({current}) es mas reciente que la "
            f"publicada ({latest}).{RESET}"
        )
    return (
        f"{GRAY}[*] No se pudo comprobar la version remota "
        f"(sin conexion o sin releases).{RESET}"
    )


def updateMenu(currentVersion: str) -> None:
    """Menu interactivo de comprobacion de version y actualizacion.

    Flujo:
    1. Consulta la ultima version en GitHub y muestra la comparacion.
    2. Si hay actualizacion y el clon es un repo git con git instalado, ofrece
       actualizar con `git pull --ff-only`.
    3. Si no es un repo git o git no esta disponible, explica como actualizar a
       mano (clon/descarga desde el repositorio).

    Args:
        currentVersion: Version local (de `AircrackManager.__version__`).
    """
    print(f"\n{BOLD}=== Actualizaciones ==={RESET}")
    print(f"Version instalada: {BOLD}{currentVersion}{RESET}")
    print(f"Repositorio: {BLUE}{REPO_URL}{RESET}")

    announce("Comprobando la ultima version en GitHub...", level="INFO", say=False)
    info = checkForUpdates(currentVersion)
    print(_statusLine(info))

    if info["status"] != "update":
        # Al dia, por delante o sin datos: no hay nada que instalar.
        return

    # Hay actualizacion. Decidir si podemos aplicarla automaticamente.
    if not isGitRepo():
        announce(
            "Esta copia no es un clon de git; no se puede actualizar sola.",
            level="WARN",
            say=False,
        )
        print(f"{GRAY}    Actualiza a mano con:{RESET}")
        print(f"{GRAY}      git clone {REPO_URL}{RESET}")
        print(f"{GRAY}    o descarga la ultima version desde el repositorio.{RESET}")
        return

    if not hasGit():
        announce(
            "git no esta instalado; no se puede actualizar automaticamente.",
            level="WARN",
            say=False,
        )
        print(f"{GRAY}    Instala git (sudo apt install git) y vuelve a intentarlo.{RESET}")
        return

    if gitHasLocalChanges():
        announce(
            "Hay cambios locales sin guardar en el clon.",
            level="WARN",
            say=False,
        )
        print(
            f"{GRAY}    Guarda o descarta tus cambios (git stash / git commit) "
            f"antes de actualizar.{RESET}"
        )
        return

    branch = gitCurrentBranch()
    branchInfo = f" (rama {branch})" if branch else ""
    answer = input(
        f"\n¿Actualizar ahora con git pull{branchInfo}? (s/n): "
    ).strip().lower()
    if answer not in ("s", "y"):
        announce("Actualizacion omitida.", level="INFO", say=False)
        return

    announce("Actualizando el repositorio...", level="INFO", say=False)
    ok, output = gitPull()
    if output:
        print(f"{GRAY}{output}{RESET}")
    if ok:
        announce(
            "Actualizacion completada. Reinicia la herramienta para usar la nueva version.",
            level="OK",
            say=False,
        )
    else:
        announce(
            "No se pudo actualizar automaticamente (revisa la salida de git).",
            level="ERROR",
            say=False,
        )
        print(
            f"{RED}    Si el clon ha divergido del remoto, resuelvelo a mano "
            f"con git.{RESET}"
        )
