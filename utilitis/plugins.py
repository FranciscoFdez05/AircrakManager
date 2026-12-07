#!/usr/bin/env python3

"""Sistema sencillo de plugins (defensivo).

Cada plugin es un .py dentro de la carpeta `plugins/` con:

- `PLUGIN` dict con `name` y `description`
- `run(context: dict)`

Este loader evita dependencias externas y permite extender el proyecto sin
modificar el core.
"""

from __future__ import annotations

import importlib.util
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from utilitis.common import GRAY, RESET, announce


@dataclass
class Plugin:
    plugin_id: str
    name: str
    description: str
    run: Callable[[dict], None]


def _pluginsDir() -> Path:
    return Path(__file__).resolve().parent.parent / "plugins"


def discoverPlugins() -> list[Plugin]:
    plugins = []
    pdir = _pluginsDir()
    if not pdir.exists():
        return plugins

    for path in sorted(pdir.glob("*.py")):
        if path.name.startswith("_"):
            continue
        plugin_id = path.stem
        try:
            spec = importlib.util.spec_from_file_location(plugin_id, str(path))
            if not spec or not spec.loader:
                continue
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)

            meta = getattr(mod, "PLUGIN", None)
            run_fn = getattr(mod, "run", None)
            if not isinstance(meta, dict) or not callable(run_fn):
                continue

            name = str(meta.get("name") or plugin_id)
            desc = str(meta.get("description") or "")
            plugins.append(Plugin(plugin_id, name, desc, run_fn))
        except Exception:
            # No bloqueamos el menu por un plugin roto.
            continue
    return plugins


def pluginsMenu(context: Optional[dict] = None):
    context = context or {}
    items = discoverPlugins()
    if not items:
        announce("No hay plugins disponibles en plugins/", level="WARN")
        return

    print(f"\n{GRAY}Plugins disponibles:{RESET}")
    for i, p in enumerate(items, 1):
        line = f"  {i}. {p.name}"
        if p.description:
            line += f" {GRAY}({p.description}){RESET}"
        print(line)
    print("  0. Volver")

    sel = input("Elige plugin: ").strip()
    if sel == "0":
        return
    if not sel.isdigit() or not (1 <= int(sel) <= len(items)):
        announce("Seleccion invalida.", level="WARN")
        return

    plugin = items[int(sel) - 1]
    announce(f"Ejecutando plugin: {plugin.name}", level="INFO", say=False)
    try:
        plugin.run(context)
    except Exception as e:
        announce(f"Error ejecutando plugin {plugin.plugin_id}: {e}", level="ERROR")
        print(f"{GRAY}{traceback.format_exc()}{RESET}")
