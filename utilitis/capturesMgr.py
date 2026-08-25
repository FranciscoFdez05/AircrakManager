#!/usr/bin/env python3
"""Gestor de capturas: listar, borrar y renombrar los archivos de captures/."""

from utilitis.common import RED, GREEN, YELLOW, GRAY, RESET, capturesPath
from config.logEvent import logEvent


def _listFiles():
    outDir = capturesPath()
    return sorted(p for p in outDir.iterdir() if p.is_file())


def manageCaptures():
    while True:
        files = _listFiles()
        print(f"\n{GRAY}Contenido de {capturesPath()}:{RESET}")
        if not files:
            print(f"{YELLOW}  (vacio){RESET}")
        else:
            for i, f in enumerate(files, 1):
                size = f.stat().st_size
                print(f"  {i}. {f.name:<32} {GRAY}{size:>10} bytes{RESET}")

        print("\n1. Borrar un archivo")
        print("2. Renombrar un archivo")
        print("3. Vaciar TODO")
        print("0. Volver")
        sel = input("--> ").strip()

        if sel == "0":
            return
        if not files and sel in ("1", "2", "3"):
            print(f"{YELLOW}[!] No hay archivos.{RESET}")
            continue

        if sel == "1":
            idx = input("Numero a borrar: ").strip()
            if idx.isdigit() and 1 <= int(idx) <= len(files):
                target = files[int(idx) - 1]
                target.unlink()
                logEvent(f"Captura borrada: {target.name}")
                print(f"{GREEN}[+] Borrado {target.name}.{RESET}")

        elif sel == "2":
            idx = input("Numero a renombrar: ").strip()
            if idx.isdigit() and 1 <= int(idx) <= len(files):
                target = files[int(idx) - 1]
                newName = input("Nuevo nombre: ").strip()
                if newName:
                    target.rename(target.with_name(newName))
                    print(f"{GREEN}[+] Renombrado a {newName}.{RESET}")

        elif sel == "3":
            confirm = input(f"{RED}¿Borrar TODO el contenido? (s/n): {RESET}").strip().lower()
            if confirm in ("s", "y"):
                for f in files:
                    try:
                        f.unlink()
                    except Exception:
                        pass
                logEvent("Directorio de capturas vaciado")
                print(f"{GREEN}[+] Capturas eliminadas.{RESET}")
