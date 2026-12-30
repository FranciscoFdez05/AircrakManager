#!/usr/bin/env python3
"""Plugin defensivo: deteccion de tormentas de deauth.

Escucha durante unos segundos las tramas de deautenticacion (management,
subtipo 0x0c) y cuenta cuantas emite cada origen. Una rafaga sostenida desde una
misma direccion es el patron de un ataque de deauth (para forzar un handshake o
para denegar servicio). No ataca: solo observa con tshark.
"""

from __future__ import annotations

import subprocess


PLUGIN = {
    "name": "Deauth flood detector",
    "description": "Detecta ataques de deautenticacion en el aire (defensivo)",
}


def run(context: dict) -> None:
    from utilitis.common import GRAY, GREEN, RED, RESET, announce, isValidIface, macVendor, requireTools
    from utilitis.defense import detectDeauthFlood, parseTsharkDeauthSources

    iface = context.get("monitor_iface")
    if not iface or not isValidIface(iface):
        announce("Necesito una interfaz en modo monitor (activa la opcion 1).", level="WARN")
        return
    if not requireTools("tshark"):
        return

    raw = input("Segundos de escucha [20]: ").strip()
    seconds = int(raw) if raw.isdigit() and int(raw) > 0 else 20

    announce(f"Escuchando tramas de deauth {seconds}s en {iface}...", level="INFO", say=False)
    try:
        res = subprocess.run(
            [
                "tshark", "-i", iface, "-a", f"duration:{seconds}",
                "-Y", "wlan.fc.type_subtype==0x0c",
                "-T", "fields", "-e", "wlan.sa",
            ],
            capture_output=True, text=True, timeout=seconds + 15,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        announce(f"Fallo ejecutando tshark: {exc}", level="ERROR")
        return

    counts = parseTsharkDeauthSources(res.stdout or "")
    total = sum(counts.values())
    alerts = detectDeauthFlood(counts, seconds, threshold=max(10, seconds))

    print("\nDeteccion de tormenta de deauth")
    print("-" * 70)
    print(f"Tramas de deauth observadas: {total} en {seconds}s")
    if not alerts:
        print(f"{GREEN}[+] Sin indicios de ataque de deauth sostenido.{RESET}")
        return

    for alert in alerts:
        vendor = macVendor(alert.source) or "?"
        print(f"{RED}[ALERT] {alert.source} ({vendor}){RESET}")
        print(f"    {alert.count} tramas  ({alert.ratePerSec:.1f}/s)")
    print("-" * 70)
    print(f"{GRAY}Un ataque de deauth puede indicar un intento de captura de handshake"
          f" o una denegacion de servicio.{RESET}")
