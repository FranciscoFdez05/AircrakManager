#!/usr/bin/env python3

"""Recomendaciones de hardening (defensivo) basadas en lo observado."""

from __future__ import annotations

from utilitis.common import BLUE, GRAY, RESET, announce
from utilitis.wifiSecurity import classifySecurity


def recommendForNetwork(net: dict):
    """Imprime recomendaciones defensivas basadas en campos del escaneo."""
    if not net:
        announce("No hay objetivo seleccionado.", level="WARN")
        return

    essid = net.get("essid") or "(sin ESSID)"
    privacy = (net.get("privacy") or "").upper()
    cipher = (net.get("cipher") or "").upper()
    auth = (net.get("auth") or "").upper()

    profile = classifySecurity(net)

    announce(f"Recomendaciones para {essid}", level="INFO", say=False)
    print(f"{GRAY}BSSID:{RESET} {net.get('bssid','?')}  {GRAY}CH:{RESET} {net.get('ch','?')}")
    if privacy or cipher or auth:
        print(f"{GRAY}SEC:{RESET} {privacy} {cipher} {auth}".strip())
    print(f"{GRAY}Modo detectado:{RESET} {BLUE}{profile.label()}{RESET}")
    print(f"{GRAY}Puntuacion de seguridad:{RESET} {BLUE}{profile.securityScore()}/100{RESET}")

    tips = []
    # Observaciones derivadas del perfil (WPA3, modo transicion, Enterprise).
    tips.extend(profile.notes)
    if "WEP" in privacy:
        tips.append("Migrar inmediatamente a WPA2/WPA3. WEP es inseguro.")
    if "OPN" in privacy or "OPEN" in privacy:
        tips.append("Evitar redes abiertas. Usar WPA2/WPA3 con clave robusta.")
    if profile.isTransition:
        tips.append("Desactivar el modo transicion y forzar WPA3-SAE si todos los clientes lo soportan.")
    if "WPA" in privacy and not profile.isWpa3:
        tips.append("Si es posible, habilitar WPA3-SAE o al menos WPA2-AES (CCMP).")
    if "TKIP" in cipher:
        tips.append("Deshabilitar TKIP. Usar AES/CCMP.")
    if profile.isEnterprise:
        tips.append("En Enterprise, validar el certificado del servidor en los clientes (evita rogue RADIUS).")
    # 802.11w (PMF) protege las tramas de gestion y es la contramedida directa
    # a los ataques de deauth y evil twin que implementa esta herramienta.
    if not profile.isWpa3:
        tips.append("Activar 802.11w (PMF) para mitigar deauth y evil twin (obligatorio en WPA3).")
    tips.append("Activar aislamiento de clientes (client isolation) en redes de invitados.")
    tips.append("Rotar la passphrase periodicamente y tras cada baja de personal.")
    tips.append("No confiar en el filtrado por MAC ni en ocultar el ESSID como medida de seguridad.")
    tips.append("Desactivar WPS si esta habilitado en el router/AP.")
    tips.append("Usar passphrase larga (>=16-20) y no reutilizada.")
    tips.append("Actualizar firmware del AP y deshabilitar servicios no necesarios.")

    print(f"\n{GRAY}Sugerencias:{RESET}")
    for t in tips:
        print(f"  - {t}")
