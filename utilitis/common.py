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
import re
import shlex
import shutil
import subprocess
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


# --- Validacion de entradas que acaban en comandos del sistema -------------
#
# Varios flujos construyen comandos que se ejecutan via `bash -c` en una
# ventana externa, interpolando valores que provienen del parseo del CSV de
# airodump-ng (BSSID, canal, MAC de cliente) o de rutas tecleadas por el
# usuario. Como la herramienta corre como root, un caracter de control del
# shell (`;`, `$()`, comillas) en esos valores podria romper el comando o
# inyectar ordenes. Validamos en el limite y, para las rutas, usamos shQuote.

_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
# Nombres de interfaz de red en Linux: hasta 15 caracteres, sin separadores de
# shell ni barras. Cubre nombres tipo wlan0, wlan0mon, wlp3s0.
_IFACE_RE = re.compile(r"^[A-Za-z0-9._-]{1,15}$")


def isValidMac(value: str) -> bool:
    """Indica si un valor tiene formato de direccion MAC (aa:bb:cc:dd:ee:ff).

    Args:
        value: Cadena a validar.

    Returns:
        True si es una MAC hexadecimal de 6 octetos separados por ':'.
    """
    return bool(value) and bool(_MAC_RE.match(value.strip()))


def isValidBssid(value: str) -> bool:
    """Indica si un valor es un BSSID valido (misma forma que una MAC).

    Args:
        value: Cadena a validar.

    Returns:
        True si tiene formato de MAC.
    """
    return isValidMac(value)


def isValidChannel(value: str) -> bool:
    """Indica si un valor es un canal WiFi plausible (entero 1-233).

    El rango cubre 2.4 GHz (1-14), 5 GHz (hasta 177) y 6 GHz / WiFi 6E, cuya
    numeracion de canales llega hasta 233. airodump-ng puede reportar '-1'
    (desconocido); ese valor se rechaza porque no es un canal fijable.

    Args:
        value: Cadena a validar.

    Returns:
        True si representa un entero dentro del rango de canales valido.
    """
    if value is None:
        return False
    text = str(value).strip()
    if not text.isdigit():
        return False
    return 1 <= int(text) <= 233


def isValidIface(value: str) -> bool:
    """Indica si un valor es un nombre de interfaz de red valido en Linux.

    Args:
        value: Cadena a validar.

    Returns:
        True si cumple el formato de nombre de interfaz (sin caracteres de
        shell ni barras, 1-15 caracteres).
    """
    return bool(value) and bool(_IFACE_RE.match(value.strip()))


# --- Resolucion del fabricante a partir del OUI de la MAC ------------------
#
# Los 3 primeros octetos de una MAC (OUI) identifican al fabricante segun el
# registro del IEEE. Mostrar ese nombre junto al BSSID o la MAC del cliente
# ayuda a reconocer el dispositivo de un vistazo (router, movil, portatil...).
# No se anade ninguna dependencia: se lee el fichero OUI que ya instalan
# aircrack-ng (airodump-ng-oui-update) o el paquete ieee-data. Si no hay
# fichero, macVendor devuelve "" y el resto de la herramienta sigue igual.

# Rutas habituales del fichero OUI en Kali/Debian, por orden de preferencia.
_OUI_PATHS: tuple[str, ...] = (
    "/var/lib/ieee-data/oui.txt",
    "/usr/share/ieee-data/oui.txt",
    "/usr/share/aircrack-ng/airodump-ng-oui.txt",
    "/etc/aircrack-ng/airodump-ng-oui.txt",
    "/usr/local/etc/aircrack-ng/airodump-ng-oui.txt",
)

# Cache del diccionario OUI -> fabricante. None indica "aun no cargado"; un
# dict vacio indica "ya se intento cargar y no habia fichero" (evita releer en
# cada fila de la tabla).
_ouiCache: Optional[dict[str, str]] = None


def _ouiPrefix(mac: str) -> str:
    """Extrae los 3 primeros octetos de una MAC como clave 'AABBCC'.

    Args:
        mac: Direccion MAC en cualquier separador (':' o '-') o sin el.

    Returns:
        Los 6 primeros digitos hexadecimales en mayusculas, o "" si no hay
        suficientes.
    """
    hexChars = re.sub(r"[^0-9A-Fa-f]", "", mac or "")[:6]
    return hexChars.upper() if len(hexChars) == 6 else ""


def _isLocallyAdministered(mac: str) -> bool:
    """Indica si la MAC es localmente administrada (bit U/L del primer octeto).

    Las MAC aleatorias de privacidad que usan moviles y portatiles modernos
    tienen este bit a 1 y no estan en el registro del IEEE, por lo que conviene
    etiquetarlas como aleatorias en vez de dejarlas sin fabricante.

    Args:
        mac: Direccion MAC.

    Returns:
        True si el bit 1 del primer octeto esta activo.
    """
    prefix = _ouiPrefix(mac)
    if not prefix:
        return False
    return bool(int(prefix[:2], 16) & 0x02)


def parseOuiFile(lines: Iterable[str]) -> dict[str, str]:
    """Parsea el fichero OUI del IEEE en un diccionario OUI -> fabricante.

    El formato del IEEE (y del fichero de aircrack-ng) usa lineas del tipo
    ``00-1A-2B   (hex)\t\tCompany Name``; solo se toman esas.

    Args:
        lines: Lineas del fichero OUI.

    Returns:
        Diccionario con la clave 'AABBCC' (mayusculas) y el nombre del
        fabricante como valor.
    """
    db: dict[str, str] = {}
    for line in lines:
        if "(hex)" not in line:
            continue
        left, _, right = line.partition("(hex)")
        prefix = _ouiPrefix(left)
        vendor = right.strip()
        if prefix and vendor:
            db[prefix] = vendor
    return db


def loadOuiDb(paths: Iterable[str] = _OUI_PATHS) -> dict[str, str]:
    """Carga el diccionario OUI del primer fichero disponible, con cache.

    Args:
        paths: Rutas candidatas del fichero OUI, por orden de preferencia.

    Returns:
        Diccionario OUI -> fabricante. Vacio si no se encuentra ningun fichero
        o no se puede leer.
    """
    global _ouiCache
    if _ouiCache is not None:
        return _ouiCache

    for path in paths:
        try:
            with open(path, "r", errors="ignore") as f:
                parsed = parseOuiFile(f)
            if parsed:
                _ouiCache = parsed
                return _ouiCache
        except OSError:
            continue

    _ouiCache = {}
    return _ouiCache


def macVendor(mac: str, maxLen: Optional[int] = None, db: Optional[dict[str, str]] = None) -> str:
    """Resuelve el fabricante de una MAC a partir de su OUI.

    Args:
        mac: Direccion MAC del dispositivo o BSSID.
        maxLen: Si se indica, recorta el nombre a esa longitud (con '…').
        db: Diccionario OUI -> fabricante a usar; por defecto el del sistema.

    Returns:
        Nombre del fabricante, "(aleatoria)" si la MAC es localmente
        administrada (tipica de aleatorizacion de privacidad), o "" si no se
        puede resolver.

    Example:
        >>> macVendor("00:1A:2B:AA:BB:CC", db={"001A2B": "Ayecom Technology"})
        'Ayecom Technology'
    """
    prefix = _ouiPrefix(mac)
    if not prefix:
        return ""

    lookup = loadOuiDb() if db is None else db
    vendor = lookup.get(prefix, "")

    if not vendor:
        if _isLocallyAdministered(mac):
            vendor = "(aleatoria)"
        else:
            return ""

    if maxLen is not None and len(vendor) > maxLen:
        vendor = vendor[: maxLen - 1] + "…"
    return vendor


def shQuote(value: str) -> str:
    """Escapa un valor para interpolarlo de forma segura en una linea de shell.

    Se usa para rutas (diccionarios, capturas, mascaras) que se pasan a
    `bash -c`. Es un simple alias de shlex.quote para dar un unico punto de uso
    en el proyecto.

    Args:
        value: Valor a escapar.

    Returns:
        El valor citado y seguro para el shell.

    Example:
        >>> shQuote("/ruta con espacios/a.cap")
        "'/ruta con espacios/a.cap'"
    """
    return shlex.quote(str(value))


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
    "packetforge-ng": "WEP (forjar ARP desde keystream)",
    "iw": "Gestion de interfaz",
    "ip": "Gestion de interfaz",
    "wash": "Escaneo WPS",
    "reaver": "Ataque WPS (Pixie/bruteforce)",
    "bully": "Ataque WPS (alternativo)",
    "hostapd": "Evil Twin (AP falso)",
    "hostapd-wpe": "Enterprise (RADIUS falso, captura EAP)",
    "dnsmasq": "Evil Twin (DHCP/DNS)",
    "asleap": "Enterprise (crack MSCHAPv2 alternativo)",
    "hcxdumptool": "Captura PMKID",
    "hcxpcapngtool": "Conversion a hash 22000",
    "hashcat": "Cracking por GPU",
    "mdk4": "Pruebas de estres (beacon/DoS)",
    "macchanger": "Randomizar MAC",
    "arpspoof": "ARP spoofing / MITM (LAN)",
    "tshark": "WPA3 / validacion y deauth (lee beacons y EAPOL)",
    "cowpatty": "Validacion de handshake completo (opcion 8)",
    "gpspipe": "Wardriving: posicion GPS via gpsd (opcion 30)",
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
    "packetforge-ng": "aircrack-ng",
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
    # Enterprise (WPA-Enterprise / EAP)
    "hostapd-wpe": "hostapd-wpe",
    "asleap": "asleap",
    # PMKID
    "hcxdumptool": "hcxdumptool",
    "hcxpcapngtool": "hcxtools",
    # Otros
    "hashcat": "hashcat",
    "mdk4": "mdk4",
    "macchanger": "macchanger",
    # MITM en la LAN
    "arpspoof": "dsniff",
    # WPA3 (deteccion de PMF leyendo beacons) y validacion de handshake
    "tshark": "tshark",
    "cowpatty": "cowpatty",
    # Wardriving (posicion GPS)
    "gpspipe": "gpsd-clients",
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


def _aptInstall(packages: Iterable[str]) -> list[str]:
    """Instala paquetes con apt-get, uno a uno para aislar los fallos.

    Instalar todos los paquetes en un unico comando hace que apt aborte la
    transaccion completa cuando uno no existe en los repositorios (por
    ejemplo hostapd-wpe o asleap, que suelen venir solo en Kali), dejando
    sin instalar incluso los paquetes que si estaban disponibles. Al
    instalarlos por separado, un paquete no disponible no impide instalar
    el resto.

    Args:
        packages: Paquetes apt a instalar.

    Returns:
        Lista de paquetes que no se pudieron instalar. Vacia si todos se
        instalaron. Si no hay apt-get disponible, devuelve todos los
        paquetes como fallidos.
    """
    pkgs = [p for p in packages if p]
    if not pkgs:
        return []

    if not toolInstalled("apt-get"):
        announce("No se encontro apt-get; no puedo instalar automaticamente.", level="WARN")
        return pkgs

    announce("Instalando dependencias con apt-get...", level="INFO", say=False)
    failed: list[str] = []
    try:
        subprocess.run(["apt-get", "update"], check=False)
        for pkg in pkgs:
            res = subprocess.run(["apt-get", "install", "-y", pkg], check=False)
            if res.returncode != 0:
                failed.append(pkg)
    except Exception as e:
        announce(f"Fallo ejecutando apt-get: {e}", level="ERROR")
        return pkgs
    return failed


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

    failed = _aptInstall(packages)
    if not failed:
        announce("Instalacion finalizada. Re-chequeando dependencias...", level="OK", say=False)
    else:
        announce(
            "Estos paquetes no se pudieron instalar: " + ", ".join(failed),
            level="WARN",
        )
        # hostapd-wpe y asleap no estan en los repos estandar de Ubuntu/Debian.
        notInRepos = [p for p in failed if p in ("hostapd-wpe", "asleap")]
        if notInRepos:
            print(f"{GRAY}    {', '.join(notInRepos)} no suele estar en los repositorios de Ubuntu/Debian;{RESET}")
            print(f"{GRAY}    se instala desde Kali Linux o compilandolo manualmente (ver README).{RESET}")

    time.sleep(1)
    showDependencyPanel()
    input(f"\n{GRAY}Pulsa Enter para continuar...{RESET}")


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


def runCommand(
    cmd: list[str],
    *,
    timeout: float = 15,
    text: bool = True,
    check: bool = False,
    quiet: bool = False,
) -> Optional[subprocess.CompletedProcess]:
    """Ejecuta un comando CORTO del sistema de forma robusta y uniforme.

    Punto unico de ejecucion para comandos de consulta o configuracion que
    terminan rapido (iw, ip, sysctl, pkill, pgrep, iptables, aircrack-ng en
    modo lectura...). Centraliza el patron que antes estaba repetido en varios
    modulos: timeout obligatorio, captura de los fallos de ejecucion y registro
    del error. Nunca usa shell=True.

    No debe emplearse para procesos de larga duracion o interactivos
    (airodump-ng, hostapd, reaver, hashcat crackeando): esos se lanzan con
    launchInTerminal o subprocess.Popen, que permiten pararlos a mano.

    Args:
        cmd: Comando y argumentos como lista. Nunca una cadena para shell.
        timeout: Segundos maximos antes de abortar el comando.
        text: Si True, decodifica stdout/stderr como texto en vez de bytes.
        check: Si True, un codigo de salida distinto de 0 lanza
            CalledProcessError (que se captura y se trata como fallo).
        quiet: Si True, no registra ni anuncia el fallo. Pensado para comandos
            de limpieza cuyo fallo es esperado e irrelevante (por ejemplo
            `pkill` sin procesos que matar o `iptables -D` de una regla que no
            existe).

    Returns:
        El CompletedProcess resultante, o None si el comando no se pudo
        ejecutar (binario ausente, timeout agotado u otro error del sistema).
        El llamante debe comprobar None antes de leer stdout/returncode.

    Example:
        >>> res = runCommand(["iw", "dev"])
        >>> if res is not None:
        ...     ifaces = res.stdout.splitlines()
    """
    printable = " ".join(str(part) for part in cmd)
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=text,
            timeout=timeout,
            check=check,
        )
    except subprocess.TimeoutExpired:
        if not quiet:
            announce(f"Tiempo agotado ({timeout}s) ejecutando: {printable}", level="ERROR")
        return None
    except (OSError, subprocess.SubprocessError) as e:
        if not quiet:
            announce(f"Fallo ejecutando {printable}: {e}", level="ERROR")
        return None


def setChannel(iface: str, channel: str):
    """Fija el canal de la interfaz en modo monitor."""
    if not channel:
        return
    try:
        subprocess.run(
            ["iw", "dev", iface, "set", "channel", str(channel)],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        # No es critico; muchos drivers cambian automaticamente.
        pass
