#!/usr/bin/env python3
"""Configuracion de pytest.

Inserta la raiz del proyecto en sys.path para que los paquetes `utilitis` y
`config` (que no definen __init__.py) sean importables desde los tests sin
depender del directorio de trabajo.
"""

import sys
from pathlib import Path

rootDir = Path(__file__).resolve().parent
if str(rootDir) not in sys.path:
    sys.path.insert(0, str(rootDir))
