#!/usr/bin/env python3
"""Internacionalizacion ligera, sin dependencias.

El proyecto es español de origen, asi que las cadenas canonicas ESTAN en
español y actuan como clave: ``t("Activar modo monitor")`` devuelve esa misma
cadena cuando el idioma es español (el caso por defecto) y su traduccion cuando
se selecciona otro idioma. Asi se puede envolver el texto existente con ``t()``
sin inventar claves artificiales, y solo hay que mantener el catalogo del idioma
de destino.

El idioma se toma de la variable de entorno ``AIRCRACK_LANG`` (``es`` por
defecto); se puede forzar en caliente con :func:`setLanguage`. Si una cadena no
esta en el catalogo, se devuelve tal cual (degradacion a español), de modo que
una traduccion incompleta nunca rompe la interfaz.
"""

from __future__ import annotations

import os
from typing import Optional

# Catalogo: idioma -> { cadena_español: traduccion }. El español no necesita
# entradas porque es la cadena canonica (se devuelve tal cual).
_CATALOG: dict[str, dict[str, str]] = {
    "en": {
        # Estado
        "Tarjeta de red seleccionada": "Selected interface",
        "El modo monitor esta": "Monitor mode is",
        "activado": "enabled",
        "desactivado": "disabled",
        "Red seleccionada": "Selected network",
        "Ninguna": "None",
        "Desconocida": "Unknown",
        # Cabeceras del menu
        "RECONOCIMIENTO": "RECON",
        "ATAQUES A LA RED (requieren objetivo)": "NETWORK ATTACKS (target required)",
        "ATAQUE A CLIENTE": "CLIENT ATTACK",
        "ATAQUE A LA LAN (MITM, modo managed)": "LAN ATTACK (MITM, managed mode)",
        "CRACKING": "CRACKING",
        "ATAQUES AUTOMATIZADOS (cadenas completas)": "AUTOMATED ATTACKS (full chains)",
        "UTILIDADES": "UTILITIES",
        "GESTION": "MANAGEMENT",
        "WARDRIVING Y DEFENSA": "WARDRIVING & DEFENSE",
        # Opciones (una muestra representativa; el resto cae a español)
        "Activar modo monitor": "Enable monitor mode",
        "Desactivar modo monitor (Managed)": "Disable monitor mode (Managed)",
        "Mostrar redes (Visual)": "Show networks (visual)",
        "Explorar redes (Seleccionar objetivo)": "Explore networks (select target)",
        "Ver usuarios de la red": "Show network clients",
        "Mapa de reconocimiento (redes + clientes)": "Recon map (networks + clients)",
        "Escanear redes con WPS (wash)": "Scan WPS-enabled networks (wash)",
        "Wardriving / exportar a WiGLE": "Wardriving / export to WiGLE",
        "Recolectar probe requests (PNL)": "Harvest probe requests (PNL)",
        "Ver resumen de la sesion": "Show session summary",
        "Plugins (defensivo)": "Plugins (defensive)",
        "Exit": "Exit",
    }
}

_lang = (os.environ.get("AIRCRACK_LANG") or "es").strip().lower()


def setLanguage(lang: str) -> None:
    """Fija el idioma activo (por ejemplo ``"es"`` o ``"en"``)."""
    global _lang
    _lang = (lang or "es").strip().lower()


def getLanguage() -> str:
    """Devuelve el codigo del idioma activo."""
    return _lang


def availableLanguages() -> list[str]:
    """Idiomas con catalogo disponible (incluye siempre el español)."""
    return sorted({"es", *_CATALOG.keys()})


def t(text: str, lang: Optional[str] = None) -> str:
    """Traduce una cadena canonica (en español) al idioma activo.

    Args:
        text: Cadena en español (clave canonica).
        lang: Idioma a usar; por defecto el activo.

    Returns:
        La traduccion si existe, o la cadena original en caso contrario.
    """
    code = (lang or _lang)
    if code == "es":
        return text
    return _CATALOG.get(code, {}).get(text, text)
