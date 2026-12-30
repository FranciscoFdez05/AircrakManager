#!/usr/bin/env python3
"""Plugin defensivo: deteccion de AP gemelo / Evil Twin.

Escanea de forma pasiva y busca ESSID que aparezcan con varios BSSID,
fabricantes (OUI) distintos o cifrados incoherentes: el patron tipico de un AP
gemelo levantado para suplantar una red legitima. No ataca a nadie.

Si hay un objetivo seleccionado en la herramienta, su BSSID se toma como
legitimo (lista blanca), de modo que cualquier otro BSSID emitiendo ese mismo
ESSID se marca como alerta.
"""

from __future__ import annotations


PLUGIN = {
    "name": "Rogue AP / Evil Twin detector",
    "description": "Detecta APs gemelos por ESSID duplicado (defensivo)",
}


def run(context: dict) -> None:
    from utilitis.common import GRAY, GREEN, RED, RESET, YELLOW, announce, isValidIface, requireTools
    from utilitis.defense import detectRogueAps
    from utilitis.recon import _liveScan, _parseReconCsv

    iface = context.get("monitor_iface")
    if not iface or not isValidIface(iface):
        announce("Necesito una interfaz en modo monitor (activa la opcion 1).", level="WARN")
        return
    if not requireTools("airodump-ng"):
        return

    known = []
    target = context.get("target") or {}
    if isinstance(target, dict) and target.get("bssid"):
        known.append(target["bssid"])

    announce("Escaneando el entorno en busca de APs gemelos...", level="INFO", say=False)
    csvFile = _liveScan(iface)
    if not csvFile:
        announce("No se genero ninguna captura de escaneo.", level="WARN")
        return

    networks, _stations = _parseReconCsv(csvFile)
    alerts = detectRogueAps(networks, knownBssids=known)

    print("\nDeteccion de AP gemelo / Evil Twin")
    print("-" * 70)
    if not alerts:
        print(f"{GREEN}[+] Sin indicios: ningun ESSID se repite con BSSID sospechosos.{RESET}")
        return

    for alert in alerts:
        color = RED if alert.severity == "alert" else YELLOW
        print(f"{color}[{alert.severity.upper()}] ESSID '{alert.essid}'{RESET}")
        for reason in alert.reasons:
            print(f"    - {reason}")
        print(f"    {GRAY}BSSID: {', '.join(alert.bssids)}{RESET}")
    print("-" * 70)
    print(f"{GRAY}Revisa manualmente los BSSID marcados antes de conectarte.{RESET}")
