#!/usr/bin/env python3
"""Cracking offline: aircrack-ng (diccionario) y hashcat (GPU, formato 22000)."""

import os
import subprocess
from pathlib import Path

from utilitis.terminal import launchInTerminal
from utilitis.common import (
    RED, GREEN, YELLOW, GRAY, RESET,
    capturesPath, requireTools, toolInstalled,
)
from config.logEvent import logEvent

# Diccionarios habituales en distribuciones de auditoria.
commonWordlists = [
    "/usr/share/wordlists/rockyou.txt",
    "/usr/share/wordlists/rockyou.txt.gz",
    "/usr/share/wordlists/fasttrack.txt",
]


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
        print(f"\n{GRAY}Diccionarios detectados:{RESET}")
        for i, w in enumerate(found, 1):
            print(f"  {i}. {w}")
        print("  0. Introducir ruta manualmente")
        sel = input("Elige diccionario: ").strip()
        if sel.isdigit() and 1 <= int(sel) <= len(found):
            return found[int(sel) - 1]

    path = input("Ruta del diccionario: ").strip()
    if not path or not os.path.exists(path):
        print(f"{RED}[!] El diccionario no existe.{RESET}")
        return None
    return path


def _toHashcat(capFile):
    """Convierte una captura (.cap/.pcapng) al formato hashcat 22000."""
    if not toolInstalled("hcxpcapngtool"):
        print(f"{RED}[!] hcxpcapngtool no esta instalado (paquete hcxtools).{RESET}")
        return None
    outFile = capFile.with_suffix(".22000")
    res = subprocess.run(
        ["hcxpcapngtool", "-o", str(outFile), str(capFile)],
        capture_output=True, text=True,
    )
    if outFile.exists() and outFile.stat().st_size > 0:
        print(f"{GREEN}[+] Hash 22000 generado: {outFile}{RESET}")
        return outFile
    print(f"{YELLOW}[!] No se extrajo ningun hash valido de {capFile.name}.{RESET}")
    if res.stderr:
        print(f"{GRAY}{res.stderr.strip()}{RESET}")
    return None


def _crackAircrack(capFile):
    wordlist = _pickWordlist()
    if not wordlist:
        return
    print(f"\n{YELLOW}[*] aircrack-ng sobre {capFile.name}...{RESET}")
    proc = launchInTerminal(
        "Aircrack-ng",
        f"aircrack-ng -w '{wordlist}' '{capFile}'",
        keepOpen=True,
    )
    if not proc:
        return
    logEvent(f"Cracking (aircrack-ng) de {capFile.name} con {Path(wordlist).name}")
    input("\nENTER para volver al menu (la ventana sigue abierta)...")


def _crackHashcat(capFile):
    if not requireTools("hashcat"):
        return
    hashFile = _toHashcat(capFile)
    if not hashFile:
        return

    print("\nModo de ataque hashcat:")
    print("1. Diccionario (-a 0)")
    print("2. Diccionario + reglas (-a 0 -r)")
    print("3. Mascara / bruteforce (-a 3)")
    mode = input("Elige [1]: ").strip() or "1"

    if mode == "3":
        mask = input("Mascara [?d?d?d?d?d?d?d?d]: ").strip() or "?d?d?d?d?d?d?d?d"
        cmd = f"hashcat -m 22000 -a 3 '{hashFile}' '{mask}'"
    else:
        wordlist = _pickWordlist()
        if not wordlist:
            return
        if mode == "2":
            rules = input("Ruta del archivo de reglas [/usr/share/hashcat/rules/best64.rule]: ").strip() \
                or "/usr/share/hashcat/rules/best64.rule"
            cmd = f"hashcat -m 22000 -a 0 '{hashFile}' '{wordlist}' -r '{rules}'"
        else:
            cmd = f"hashcat -m 22000 -a 0 '{hashFile}' '{wordlist}'"

    print(f"{YELLOW}[*] Lanzando hashcat...{RESET}")
    proc = launchInTerminal("Hashcat", cmd, keepOpen=True)
    if not proc:
        return
    logEvent(f"Cracking (hashcat) de {hashFile.name} modo {mode}")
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
    engine = input("Elige [1]: ").strip() or "1"

    if engine == "2":
        _crackHashcat(capFile)
    else:
        if not requireTools("aircrack-ng"):
            return
        if capFile.suffix != ".cap":
            print(f"{YELLOW}[!] aircrack-ng necesita un .cap; usa hashcat para {capFile.suffix}.{RESET}")
            return
        _crackAircrack(capFile)
