#!/usr/bin/env python3

"""Analisis defensivo de capturas e informes.

No realiza cracking ni explota redes. Solo:
- inventario de capturas
- validacion basica (tamanio, hash, presencia de handshake segun aircrack-ng)
- export de informe (txt/json)
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional

from utilitis.common import (
    GRAY,
    RESET,
    announce,
    capturesPath,
    requireTools,
    toolInstalled,
)


def _listCaptures():
    outDir = capturesPath()
    return sorted(list(outDir.glob("*.cap")) + list(outDir.glob("*.pcapng")) + list(outDir.glob("*.22000")))


def _pickFromList(items, prompt, render=str):
    for i, it in enumerate(items, 1):
        print(f"  {i}. {render(it)}")
    print("  0. Cancelar")
    sel = input(prompt).strip()
    if sel == "0" or not sel.isdigit() or not (1 <= int(sel) <= len(items)):
        return None
    return items[int(sel) - 1]


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _aircrackHandshakeStatus(capFile: Path) -> dict:
    """Usa aircrack-ng para inferir si hay handshake en el .cap."""
    if not toolInstalled("aircrack-ng"):
        return {"available": False, "handshake": None, "raw": None}

    try:
        res = subprocess.run(
            ["aircrack-ng", str(capFile)],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except Exception as e:
        return {"available": True, "handshake": None, "raw": f"error: {e}"}

    out = (res.stdout or "") + "\n" + (res.stderr or "")
    ok = ("1 handshake" in out) or ("handshake)" in out) or ("WPA handshake" in out)
    return {"available": True, "handshake": ok, "raw": out[:8000]}


def _hcxExtractStatus(pcapngFile: Path) -> dict:
    """Si hay hcxtools, intenta extraer hashes (solo para validar calidad)."""
    if not toolInstalled("hcxpcapngtool"):
        return {"available": False, "hashes": None, "raw": None}

    outDir = capturesPath()
    tmp = outDir / (pcapngFile.stem + ".tmp_validate.22000")
    try:
        if tmp.exists():
            tmp.unlink()
    except Exception:
        pass

    try:
        res = subprocess.run(
            ["hcxpcapngtool", "-o", str(tmp), str(pcapngFile)],
            capture_output=True,
            text=True,
            timeout=60,
        )
    except Exception as e:
        return {"available": True, "hashes": None, "raw": f"error: {e}"}

    hashes = None
    if tmp.exists():
        try:
            hashes = sum(1 for _ in open(tmp, "r", encoding="utf-8", errors="ignore"))
        except Exception:
            hashes = None
        try:
            tmp.unlink()
        except Exception:
            pass

    raw = (res.stdout or "")
    if res.stderr:
        raw += "\n" + res.stderr
    return {"available": True, "hashes": hashes, "raw": raw[:8000]}


def analyzeCapture(path: Path) -> dict:
    info = {
        "file": str(path),
        "name": path.name,
        "suffix": path.suffix,
        "size": path.stat().st_size if path.exists() else None,
        "mtime": datetime.fromtimestamp(path.stat().st_mtime).isoformat(timespec="seconds") if path.exists() else None,
        "sha256": _sha256(path) if path.exists() else None,
        "handshake": None,
        "pmkid_hashes": None,
        "notes": [],
    }

    if not path.exists() or info["size"] == 0:
        info["notes"].append("Archivo inexistente o vacio")
        return info

    if path.suffix == ".cap":
        ac = _aircrackHandshakeStatus(path)
        info["handshake"] = ac.get("handshake")
        if ac.get("available") and ac.get("handshake") is False:
            info["notes"].append("aircrack-ng no detecta handshake valido")
    elif path.suffix == ".pcapng":
        hx = _hcxExtractStatus(path)
        info["pmkid_hashes"] = hx.get("hashes")
        if hx.get("available") and (hx.get("hashes") == 0):
            info["notes"].append("hcxpcapngtool no extrajo hashes (PMKID/EAPOL)")
    elif path.suffix == ".22000":
        try:
            lines = sum(1 for _ in open(path, "r", encoding="utf-8", errors="ignore"))
            info["pmkid_hashes"] = lines
        except Exception:
            pass

    return info


def _renderTxtReport(info: dict) -> str:
    lines = []
    lines.append("AircrackManager - Informe de captura")
    lines.append("=" * 40)
    lines.append(f"Archivo: {info.get('file')}")
    lines.append(f"SHA256:  {info.get('sha256')}")
    lines.append(f"Tamano:  {info.get('size')} bytes")
    lines.append(f"Fecha:   {info.get('mtime')}")
    lines.append("")
    if info.get("handshake") is not None:
        lines.append(f"Handshake detectado: {info.get('handshake')}")
    if info.get("pmkid_hashes") is not None:
        lines.append(f"Hashes/lineas extraibles: {info.get('pmkid_hashes')}")
    if info.get("notes"):
        lines.append("")
        lines.append("Notas:")
        for n in info["notes"]:
            lines.append(f"- {n}")
    lines.append("")
    lines.append("Recomendaciones defensivas:")
    lines.append("- Verifica que el AP tenga WPS deshabilitado.")
    lines.append("- Usa WPA2-AES o WPA3-SAE, evita TKIP/WEP.")
    lines.append("- Mantener firmware del router/AP actualizado.")
    return "\n".join(lines) + "\n"


def exportReport(info: dict) -> tuple[Path, Path]:
    outDir = capturesPath()
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = outDir / f"report_{Path(info['name']).stem}_{ts}"

    jsonPath = base.with_suffix(".json")
    txtPath = base.with_suffix(".txt")

    jsonPath.write_text(json.dumps(info, indent=2, ensure_ascii=False), encoding="utf-8")
    txtPath.write_text(_renderTxtReport(info), encoding="utf-8")
    return jsonPath, txtPath


def auditCapturesMenu():
    """Menu interactivo para analizar capturas y generar informes."""
    caps = _listCaptures()
    if not caps:
        announce(f"No hay capturas en {capturesPath()}", level="WARN")
        return

    print(f"\n{GRAY}Capturas disponibles:{RESET}")
    cap = _pickFromList(caps, "Elige captura/hash: ", lambda p: p.name)
    if not cap:
        return

    # Si es .cap, recomendamos aircrack-ng instalado para la validacion.
    if cap.suffix == ".cap":
        requireTools("aircrack-ng")

    info = analyzeCapture(cap)
    announce("Resumen:", level="INFO", say=False)
    print(f"  - Archivo: {info.get('name')}")
    print(f"  - SHA256:  {info.get('sha256')}")
    if info.get("handshake") is not None:
        print(f"  - Handshake: {info.get('handshake')}")
    if info.get("pmkid_hashes") is not None:
        print(f"  - Hashes/lineas: {info.get('pmkid_hashes')}")
    if info.get("notes"):
        for n in info["notes"]:
            print(f"  - Nota: {n}")

    ans = input("\n¿Exportar informe (json/txt) en captures/? (s/n): ").strip().lower()
    if ans in ("s", "y"):
        jsonPath, txtPath = exportReport(info)
        announce(f"Informe generado: {jsonPath.name} / {txtPath.name}", level="OK", say=False)
