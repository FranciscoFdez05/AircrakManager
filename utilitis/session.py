#!/usr/bin/env python3
"""Resumen de sesion en JSON para trazabilidad e informes de auditoria.

Cada ejecucion de la herramienta abre (de forma perezosa) un fichero
``captures/session_YYYYMMDD_HHMMSS.json`` donde se registran los hitos de la
auditoria: objetivo seleccionado, ataques lanzados, capturas generadas y
resultados, con sus marcas de tiempo. El fichero se reescribe entero en cada
``record`` para que un cierre abrupto (Ctrl+C, cuelgue de una herramienta
externa) no deje el resumen a medias.

El objetivo es doble:

- Dejar constancia reproducible de lo que se hizo, util para redactar el
  informe de un pentest autorizado.
- Permitir que otros scripts consuman el resultado (el JSON es estable y
  autodescriptivo), encadenando la herramienta en flujos mayores.

El acceso se encapsula en :class:`SessionReport` (patron Repository, con la ruta
inyectable para los tests) y un singleton por defecto via :func:`getSession`.
La serializacion pura vive en :func:`buildSessionDocument`, sin tocar disco,
para poder testearla.
"""

from __future__ import annotations

import json
import os
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from utilitis.common import announce, capturesPath


def buildSessionDocument(
    sessionId: str,
    startedAt: float,
    events: list[dict],
    *,
    now: Optional[float] = None,
) -> dict:
    """Construye el documento JSON del resumen de sesion (funcion pura).

    Args:
        sessionId: Identificador legible de la sesion (``session_...``).
        startedAt: Marca de tiempo (epoch) de inicio de la sesion.
        events: Lista de eventos ya registrados, en orden cronologico.
        now: Marca de tiempo actual; por defecto ``time.time()``. Inyectable
            para que los tests obtengan una duracion determinista.

    Returns:
        Diccionario serializable con metadatos de la sesion y sus eventos.
    """
    current = time.time() if now is None else now
    return {
        "schema": "aircrackmanager/session/1",
        "sessionId": sessionId,
        "startedAt": datetime.fromtimestamp(startedAt).isoformat(timespec="seconds"),
        "updatedAt": datetime.fromtimestamp(current).isoformat(timespec="seconds"),
        "durationSeconds": max(0, int(current - startedAt)),
        "eventCount": len(events),
        "events": events,
    }


class SessionReport:
    """Registro persistente, en JSON, de los hitos de una sesion de auditoria."""

    def __init__(self, path: Optional[Path] = None) -> None:
        """Inicializa el resumen de sesion.

        Args:
            path: Ruta del fichero JSON. Si se omite, se genera una ruta
                ``captures/session_YYYYMMDD_HHMMSS.json`` con la hora de inicio.
        """
        self.startedAt = time.time()
        stamp = datetime.fromtimestamp(self.startedAt).strftime("%Y%m%d_%H%M%S")
        self.sessionId = f"session_{stamp}"
        if path is None:
            path = capturesPath() / f"{self.sessionId}.json"
        self.path = Path(path)
        self.events: list[dict] = []

    def record(self, event: str, **data: Any) -> None:
        """Registra un hito de la sesion y reescribe el fichero.

        Nunca lanza: un fallo al escribir el resumen no debe interrumpir una
        auditoria en curso.

        Args:
            event: Nombre corto del hito (por ejemplo ``"target-selected"``).
            **data: Campos adicionales serializables del hito.
        """
        entry = {
            "at": datetime.now().isoformat(timespec="seconds"),
            "event": event,
        }
        entry.update(data)
        self.events.append(entry)
        self._flush()

    def _flush(self) -> None:
        """Vuelca el documento completo a disco de forma tolerante a fallos."""
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            doc = buildSessionDocument(self.sessionId, self.startedAt, self.events)
            self.path.write_text(
                json.dumps(doc, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        except Exception as exc:  # pragma: no cover - defensivo
            announce(f"No se pudo guardar el resumen de sesion: {exc}", level="WARN", say=False)


# Singleton por defecto para uso de la aplicacion.
_session: Optional[SessionReport] = None


def getSession() -> SessionReport:
    """Devuelve el resumen de sesion compartido por la aplicacion."""
    global _session
    if _session is None:
        _session = SessionReport()
    return _session


def record(event: str, **data: Any) -> None:
    """Atajo para registrar un hito en el resumen de sesion por defecto.

    Pensado para llamarse desde cualquier modulo sin preocuparse de la
    instancia. Es defensivo: si algo falla, no interrumpe el flujo.
    """
    try:
        getSession().record(event, **data)
    except Exception:  # pragma: no cover - defensivo
        pass


def sessionPath() -> Optional[str]:
    """Ruta del fichero de la sesion actual, o None si aun no se abrio nada."""
    if _session is None:
        return None
    return str(_session.path)


def showSessionSummary() -> None:
    """Muestra por consola un resumen legible de la sesion actual."""
    from utilitis.common import BOLD, GRAY, GREEN, RESET

    sess = getSession()
    print(f"\n{BOLD}Resumen de la sesion actual{RESET}")
    print("-" * 60)
    print(f"ID:       {sess.sessionId}")
    print(f"Fichero:  {sess.path}")
    elapsed = max(0, int(time.time() - sess.startedAt))
    minutes, seconds = divmod(elapsed, 60)
    print(f"Duracion: {minutes}m {seconds:02d}s")
    print("-" * 60)
    if not sess.events:
        print(f"{GRAY}Aun no se ha registrado ningun hito en esta sesion.{RESET}")
        return
    for entry in sess.events:
        when = entry.get("at", "")
        name = entry.get("event", "-")
        extra = {k: v for k, v in entry.items() if k not in ("at", "event")}
        detail = "  ".join(f"{k}={v}" for k, v in extra.items())
        print(f"{GREEN}{when}{RESET}  {name}  {GRAY}{detail}{RESET}".rstrip())
    print("-" * 60)
    if os.path.exists(sess.path):
        print(f"{GRAY}El resumen completo (JSON) esta en {sess.path}{RESET}")
