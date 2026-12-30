#!/usr/bin/env python3
"""Cracking offline: aircrack-ng (diccionario) y hashcat (GPU, formato 22000)."""

import os
import re
import subprocess
from pathlib import Path

from utilitis.terminal import launchInTerminal
from utilitis.common import (
    RED, GREEN, YELLOW, GRAY, RESET,
    baseDir, capturesPath, requireTools, toolInstalled, shQuote,
)
from config.logEvent import logEvent

# Diccionario rockyou incluido en el propio proyecto (ruta por defecto).
bundledRockyou = baseDir / "wordlists" / "rockyou.txt"

# Diccionarios habituales en distribuciones de auditoria.
commonWordlists = [
    str(bundledRockyou),
    "/usr/share/wordlists/rockyou.txt",
    "/usr/share/wordlists/rockyou.txt.gz",
    "/usr/share/wordlists/fasttrack.txt",
]


def defaultWordlist():
    """Devuelve la ruta del primer diccionario existente, o None.

    Prioriza el rockyou incluido en el proyecto para que el flujo funcione sin
    que el usuario tenga que escribir una ruta.
    """
    return next((w for w in commonWordlists if os.path.exists(w)), None)


def _listCaptures():
    outDir = capturesPath()
    return sorted(list(outDir.glob("*.cap")) + list(outDir.glob("*.pcapng")))


def _pickFromList(items, prompt, render=str):
    for i, it in enumerate(items, 1):
        print(f"  {i}. {render(it)}")
    print("  0. Cancelar")
    sel = input(prompt).strip()
    if sel == "0" or not sel.isdigit() or not (1 <= int(sel) <= len(items)):
        return None
    return items[int(sel) - 1]


def _pickWordlist():
    found = [w for w in commonWordlists if os.path.exists(w)]
    if found:
        default = found[0]
        print(f"\n{GRAY}Diccionarios detectados:{RESET}")
        for i, w in enumerate(found, 1):
            tag = f" {GREEN}(por defecto){RESET}" if w == default else ""
            print(f"  {i}. {w}{tag}")
        print("  0. Introducir ruta manualmente")
        sel = input(f"Elige diccionario [ENTER = {Path(default).name}]: ").strip()
        if not sel:
            return default
        if sel.isdigit() and 1 <= int(sel) <= len(found):
            return found[int(sel) - 1]

    path = input("Ruta del diccionario: ").strip()
    if not path or not os.path.exists(path):
        print(f"{RED}[!] El diccionario no existe.{RESET}")
        return None
    return path


def potfile():
    """Ruta del potfile compartido donde hashcat persiste las claves crackeadas."""
    return capturesPath() / "cracked.potfile"


def sessionName(hashFile) -> str:
    """Nombre de sesion hashcat estable y seguro a partir de la captura.

    Un nombre deterministico (derivado del nombre del hash) permite reanudar el
    crackeo exacto mas tarde con ``--restore``.

    Args:
        hashFile: Ruta del fichero .22000.

    Returns:
        Un identificador de sesion sin caracteres problematicos.
    """
    stem = Path(hashFile).stem
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", stem)
    return f"acm_{safe}"


def buildHashcatCommand(
    hashFile,
    mode: str,
    *,
    potfilePath,
    wordlist=None,
    rules=None,
    mask=None,
    session: str = "",
    restore: bool = False,
) -> str:
    """Construye la linea de comando de hashcat (funcion pura y testeable).

    Centraliza el escapado y el orden de los argumentos para los tres modos de
    ataque y para la reanudacion de sesiones. No ejecuta nada.

    Args:
        hashFile: Ruta del hash en formato 22000.
        mode: "dict", "rules" o "mask".
        potfilePath: Ruta del potfile persistente.
        wordlist: Diccionario (modos "dict" y "rules").
        rules: Fichero de reglas (modo "rules").
        mask: Mascara (modo "mask").
        session: Nombre de sesion para poder reanudar; vacio = sin sesion.
        restore: Si True, genera un comando de reanudacion (``--restore``), que
            ignora el resto de parametros del ataque.

    Returns:
        La linea de comando lista para lanzar en un terminal.
    """
    parts = ["hashcat", "-m", "22000"]
    if session:
        parts += ["--session", shQuote(session)]
    parts += ["--potfile-path", shQuote(str(potfilePath))]

    if restore:
        parts.append("--restore")
        return " ".join(parts)

    hashArg = shQuote(str(hashFile))
    if mode == "mask":
        parts += ["-a", "3", hashArg, shQuote(mask or "?d?d?d?d?d?d?d?d")]
    elif mode == "rules":
        parts += ["-a", "0", hashArg, shQuote(str(wordlist)), "-r", shQuote(str(rules))]
    else:
        parts += ["-a", "0", hashArg, shQuote(str(wordlist))]
    return " ".join(parts)


def listHashcatSessions():
    """Lista los ficheros .restore de sesiones hashcat reanudables.

    Busca en los directorios habituales de hashcat (el actual y el de datos del
    usuario).

    Returns:
        Lista de nombres de sesion (sin extension) encontrados.
    """
    candidates = [
        Path.cwd(),
        Path.home() / ".local" / "share" / "hashcat" / "sessions",
        Path.home() / ".hashcat" / "sessions",
    ]
    names = set()
    for d in candidates:
        try:
            for f in d.glob("*.restore"):
                names.add(f.stem)
        except Exception:
            continue
    return sorted(names)


def _showCracked():
    """Muestra, via 'hashcat --show', las claves ya recuperadas en el potfile."""
    if not requireTools("hashcat"):
        return
    pot = potfile()
    if not pot.exists() or pot.stat().st_size == 0:
        print(f"{YELLOW}[!] Aun no hay claves en el potfile ({pot}).{RESET}")
        return

    hashFiles = sorted(capturesPath().glob("*.22000"))
    if not hashFiles:
        print(f"{GRAY}[*] Contenido del potfile ({pot}):{RESET}")
        print(pot.read_text(encoding="utf-8", errors="ignore").strip())
        return

    print(f"\n{GRAY}Hash .22000 a consultar:{RESET}")
    hashFile = _pickFromList(hashFiles, "Elige: ", lambda c: c.name)
    if not hashFile:
        return
    # Sin capture_output: la salida de hashcat --show (las claves ya
    # recuperadas) se muestra directamente al usuario. Se le pone timeout por
    # si la inicializacion del backend se bloquea.
    try:
        subprocess.run(
            ["hashcat", "-m", "22000", str(hashFile), "--show",
             "--potfile-path", str(pot)],
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError) as e:
        print(f"{RED}[!] Fallo al ejecutar hashcat --show: {e}{RESET}")


def _toHashcat(capFile):
    """Convierte una captura (.cap/.pcapng) al formato hashcat 22000."""
    if not toolInstalled("hcxpcapngtool"):
        print(f"{RED}[!] hcxpcapngtool no esta instalado (paquete hcxtools).{RESET}")
        return None
    outFile = capFile.with_suffix(".22000")
    try:
        res = subprocess.run(
            ["hcxpcapngtool", "-o", str(outFile), str(capFile)],
            capture_output=True, text=True, timeout=120,
        )
    except (OSError, subprocess.SubprocessError) as e:
        print(f"{RED}[!] Fallo al ejecutar hcxpcapngtool: {e}{RESET}")
        return None
    if outFile.exists() and outFile.stat().st_size > 0:
        print(f"{GREEN}[+] Hash 22000 generado: {outFile}{RESET}")
        return outFile
    print(f"{YELLOW}[!] No se extrajo ningun hash valido de {capFile.name}.{RESET}")
    if res.stderr:
        print(f"{GRAY}{res.stderr.strip()}{RESET}")
    return None


def hasHandshake(capFile):
    """Comprueba si el .cap contiene al menos un handshake WPA procesable.

    aircrack-ng lista cada red como 'WPA (N handshake)'. Solo con N >= 1 tiene
    sentido lanzar el crackeo; en caso contrario aircrack arranca y se cierra al
    instante ('no EAPOL data'), dando la sensacion de que se cuelga.

    Args:
        capFile: Ruta al fichero .cap a inspeccionar.

    Returns:
        bool | None: True/False si se pudo determinar, None si aircrack-ng no
        esta disponible o falla la comprobacion.
    """
    try:
        res = subprocess.run(
            ["aircrack-ng", str(capFile)],
            capture_output=True, text=True, timeout=30,
        )
    except Exception:
        return None
    counts = re.findall(r"\((\d+)\s+handshake\)", res.stdout)
    if not counts:
        return None
    return any(int(c) >= 1 for c in counts)


def _crackAircrack(capFile):
    hs = hasHandshake(capFile)
    if hs is False:
        print(f"{RED}[!] La captura {capFile.name} no contiene ningun handshake valido.{RESET}")
        print(f"{GRAY}    aircrack-ng no puede crackearla (0 handshake / sin EAPOL).{RESET}")
        print(f"{GRAY}    Vuelve a capturar el handshake (opcion de captura + deauth) antes de crackear.{RESET}")
        return

    wordlist = _pickWordlist()
    if not wordlist:
        return
    # Guardamos la clave encontrada en un fichero para dejar constancia del hallazgo.
    keyFile = capturesPath() / f"{capFile.stem}.key"
    print(f"\n{YELLOW}[*] aircrack-ng sobre {capFile.name}...{RESET}")
    proc = launchInTerminal(
        "Aircrack-ng",
        f"aircrack-ng -w {shQuote(str(wordlist))} -l {shQuote(str(keyFile))} "
        f"{shQuote(str(capFile))}",
        keepOpen=True,
    )
    if not proc:
        return
    print(f"{GRAY}[*] Si la clave aparece, quedara en {keyFile}{RESET}")
    logEvent(f"Cracking (aircrack-ng) de {capFile.name} con {Path(wordlist).name}")
    input("\nENTER para volver al menu (la ventana sigue abierta)...")


def _crackHashcat(capFile):
    if not requireTools("hashcat"):
        return
    hashFile = _toHashcat(capFile)
    if not hashFile:
        print(f"{GRAY}    La captura no contiene EAPOL (handshake) ni PMKID procesables.{RESET}")
        print(f"{GRAY}    Vuelve a capturar el handshake o el PMKID del objetivo antes de crackear.{RESET}")
        return

    print("\nModo de ataque hashcat:")
    print("1. Diccionario (-a 0)")
    print("2. Diccionario + reglas (-a 0 -r)")
    print("3. Mascara / bruteforce (-a 3)")
    mode = input("Elige [1]: ").strip() or "1"

    # Nombre de sesion deterministico: permite reanudar este crackeo con
    # --restore si se interrumpe (engine 4 del menu de cracking).
    session = sessionName(hashFile)

    if mode == "3":
        mask = input("Mascara [?d?d?d?d?d?d?d?d]: ").strip() or "?d?d?d?d?d?d?d?d"
        cmd = buildHashcatCommand(hashFile, "mask", potfilePath=potfile(), mask=mask, session=session)
    else:
        wordlist = _pickWordlist()
        if not wordlist:
            return
        if mode == "2":
            rules = input("Ruta del archivo de reglas [/usr/share/hashcat/rules/best64.rule]: ").strip() \
                or "/usr/share/hashcat/rules/best64.rule"
            cmd = buildHashcatCommand(
                hashFile, "rules", potfilePath=potfile(),
                wordlist=wordlist, rules=rules, session=session,
            )
        else:
            cmd = buildHashcatCommand(
                hashFile, "dict", potfilePath=potfile(),
                wordlist=wordlist, session=session,
            )

    print(f"{YELLOW}[*] Lanzando hashcat (sesion '{session}')...{RESET}")
    proc = launchInTerminal("Hashcat", cmd, keepOpen=True)
    if not proc:
        return
    logEvent(f"Cracking (hashcat) de {hashFile.name} modo {mode} sesion {session}")
    print(f"{GRAY}    Si se interrumpe, reanudalo con la opcion 'Reanudar sesion hashcat'.{RESET}")
    input("\nENTER para volver al menu (la ventana sigue abierta)...")


def _resumeHashcat():
    """Reanuda una sesion hashcat interrumpida via ``--restore``."""
    if not requireTools("hashcat"):
        return
    sessions = listHashcatSessions()
    if not sessions:
        print(f"{YELLOW}[!] No hay sesiones hashcat reanudables (.restore).{RESET}")
        return
    print(f"\n{GRAY}Sesiones reanudables:{RESET}")
    chosen = _pickFromList(sessions, "Elige sesion: ", str)
    if not chosen:
        return
    cmd = buildHashcatCommand("", "dict", potfilePath=potfile(), session=chosen, restore=True)
    print(f"{YELLOW}[*] Reanudando sesion '{chosen}'...{RESET}")
    proc = launchInTerminal("Hashcat (restore)", cmd, keepOpen=True)
    if not proc:
        return
    logEvent(f"Reanudando sesion hashcat {chosen}")
    input("\nENTER para volver al menu (la ventana sigue abierta)...")


def crackCapture():
    """Selecciona una captura y elige motor de cracking (aircrack-ng o hashcat)."""
    captures = _listCaptures()
    if not captures:
        print(f"{YELLOW}[!] No hay capturas en {capturesPath()}.{RESET}")
        print(f"{GRAY}    Captura un handshake o PMKID primero.{RESET}")
        return

    print(f"\n{GRAY}Capturas disponibles:{RESET}")
    capFile = _pickFromList(captures, "Elige la captura: ", lambda c: c.name)
    if not capFile:
        return

    print("\nMotor de cracking:")
    print("1. aircrack-ng (CPU, diccionario)")
    print("2. hashcat (GPU, formato 22000: diccionario/reglas/mascara)")
    print("3. Ver claves ya crackeadas (potfile)")
    print("4. Reanudar sesion hashcat (--restore)")
    engine = input("Elige [1]: ").strip() or "1"

    if engine == "4":
        _resumeHashcat()
    elif engine == "3":
        _showCracked()
    elif engine == "2":
        _crackHashcat(capFile)
    else:
        if not requireTools("aircrack-ng"):
            return
        if capFile.suffix != ".cap":
            print(f"{YELLOW}[!] aircrack-ng necesita un .cap; usa hashcat para {capFile.suffix}.{RESET}")
            return
        _crackAircrack(capFile)
