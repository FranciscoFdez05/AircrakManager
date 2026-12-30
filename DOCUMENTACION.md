<p align="center">
	<a href="DOCUMENTACION.md"><img src="https://img.shields.io/badge/Espa%C3%B1ol-238636?style=for-the-badge" alt="Español (idioma actual)" /></a>
	<a href="DOCUMENTATION.en.md"><img src="https://img.shields.io/badge/English-30363D?style=for-the-badge" alt="Read in English" /></a>
</p>

<h1 align="center">Documentación de AircrackManager</h1>

Documentación técnica del proyecto. El [README](README.md) resume qué es y cómo
usarlo; este documento detalla cómo está construido, cómo funciona cada parte,
qué configuración y formatos de datos maneja, y cómo se prueba y se publica.

## Índice

- [Arquitectura](#arquitectura)
- [Estructura de carpetas](#estructura-de-carpetas)
- [El punto de entrada](#el-punto-de-entrada)
- [Módulos](#módulos)
- [Configuración y estado](#configuración-y-estado)
- [Formatos de datos](#formatos-de-datos)
- [Sistema de plugins](#sistema-de-plugins)
- [Internacionalización](#internacionalización)
- [Seguridad de la ejecución](#seguridad-de-la-ejecución)
- [Pruebas](#pruebas)
- [Compilación y empaquetado](#compilación-y-empaquetado)
- [Publicación de versiones](#publicación-de-versiones)

## Arquitectura

AircrackManager es una aplicación de **consola, en Python puro (solo biblioteca
estándar)**, para Linux. No hay servidor, base de datos ni dependencias de PyPI
en ejecución: todo el trabajo real lo hacen **herramientas del sistema**
(`aircrack-ng`, `iw`, `ip`, `hostapd`, `reaver`, `hashcat`...), que la aplicación
orquesta.

El diseño sigue tres ideas:

1. **Un punto de entrada delgado.** [AircrackManager.py](AircrackManager.py)
   contiene el bucle del menú y el despacho de opciones; cada acción vive en su
   propio módulo dentro de [utilitis/](utilitis/). Añadir una opción es escribir
   un módulo e invocarlo desde el `elif` correspondiente.

2. **Separación entre lógica pura y efectos.** Las partes deterministas (parseo
   de CSV, validadores, puntuación de seguridad, construcción de grafos y CSV,
   comparación de versiones...) son funciones puras, sin tocar disco, red ni
   procesos, para poder probarlas sin hardware. Los módulos aíslan en funciones
   concretas (`verifyHandshake`, `readGpsFix`, `_liveScan`...) el único punto que
   ejecuta herramientas externas.

3. **Ejecución robusta.** La herramienta corre como root y lanza comandos en
   terminales externas; valida en el límite todo valor que acaba en un comando y
   escapa las rutas con `shlex.quote` (ver [Seguridad](#seguridad-de-la-ejecución)).

El flujo de datos típico: un escaneo de `airodump-ng` escribe un CSV temporal →
un parser puro lo convierte en listas de diccionarios (redes y estaciones) → esa
estructura alimenta la exploración, el mapa, el wardriving, la recolección de
probes y la detección defensiva.

## Estructura de carpetas

```
AircrackManager.py       Punto de entrada: banner, menú en dos columnas y despacho
conftest.py              Configuración de pytest (añade la raíz al sys.path)
pyproject.toml           Metadatos, empaquetado y configuración de ruff/mypy/pytest
requirements.txt         Documenta las dependencias de SISTEMA (no de PyPI)
requirements-dev.txt     pytest, ruff, mypy (solo desarrollo)
utilitis/                Un módulo por responsabilidad (ver más abajo)
config/
  logEvent.py            Registro de eventos con rotación en config/monitorLog.txt
  monitorIface.txt       Interfaz en modo monitor guardada (no versionado)
  monitorLog.txt         Log de eventos (no versionado)
plugins/
  example_capture_inventory.py  Plugin de ejemplo (inventario de capturas)
  rogue_ap_detector.py          Plugin defensivo: rogue AP / Evil Twin
  deauth_flood_detector.py      Plugin defensivo: tormenta de deauth
  portals/                      Plantillas HTML de portal cautivo (una por archivo)
captures/                Capturas, informes y resúmenes de sesión (no versionado)
wordlists/               Diccionarios (rockyou.txt; no versionado)
scripts/                 Utilidades auxiliares
tests/                   Suite de pytest
.github/workflows/
  ci.yml                 Linter + tipos + tests en Python 3.9–3.12
  release.yml            Crea la release en borrador al empujar un tag vX.Y.Z
```

> **Nota:** el paquete se llama `utilitis` (sin la segunda «i» de «utilities»); es
> el nombre real del directorio y de los imports. El repositorio remoto es
> `AircrakManager` (sin la segunda «c»).

## El punto de entrada

[AircrackManager.py](AircrackManager.py) define `__version__` (la fuente de
verdad de la versión, que el workflow de release valida) y un bucle `main()` que:

1. Comprueba que el sistema es Linux (`osCheck`) y, si no, sale.
2. Solicita privilegios de root re-ejecutándose con `sudo` (`check_sudo`).
3. Lanza un chequeo de dependencias al arrancar (`startupDependencyCheck`).
4. Dibuja el banner y el menú en dos columnas, centrado y alineado según el ancho
   real de la terminal, y despacha la opción elegida.

Helpers de presentación: `visibleLen` (mide el ancho ignorando los códigos ANSI),
`menuOption` / `menuHeader` (formato de líneas y cabeceras) y `renderTwoColumns`
(alineado de las dos columnas). Las entradas numéricas se normalizan, de modo que
`07` y `7` seleccionan la misma opción. `requireTarget` verifica que haya un
objetivo seleccionado y el modo monitor activo antes de los ataques a la red.

## Módulos

### Núcleo compartido

| Módulo | Responsabilidad |
|--------|-----------------|
| [common.py](utilitis/common.py) | Colores ANSI, rutas (`capturesPath`), chequeo de dependencias (`toolInstalled`, `requireTools`, paneles), validadores (`isValidMac`, `isValidChannel`, `isValidIface`), resolución de fabricante por OUI (`macVendor`, `parseOuiFile`, `loadOuiDb`), `shQuote`, avisos (`announce`) y TTS opcional (`speak`). |
| [terminal.py](utilitis/terminal.py) | Detección del emulador de terminal y lanzamiento de comandos en ventanas externas (`getTerminal`, `launchInTerminal`, `TerminalProcess`). |
| [session.py](utilitis/session.py) | Resumen de sesión en JSON (`SessionReport`, `record`, `buildSessionDocument`, `showSessionSummary`). |
| [jobs.py](utilitis/jobs.py) | Registro y control de ataques en segundo plano lanzados en terminales (`JobsRepository`, `registerJob`, `activeJobsCount`, `jobsMenu`). |
| [i18n.py](utilitis/i18n.py) | Traducción ligera por catálogo (`t`, `setLanguage`). |
| [config/logEvent.py](config/logEvent.py) | Registro de eventos con niveles, eco opcional a consola y rotación del fichero de log. |

### Interfaz y reconocimiento

| Módulo | Responsabilidad |
|--------|-----------------|
| [activeDisable.py](utilitis/activeDisable.py) | Modo monitor (`startMonitor`, `stopMonitor`, `isMonitorActive`), persistencia de la interfaz y randomización de MAC (`randomizeMac`). |
| [showNetworks.py](utilitis/showNetworks.py) | Escaneo/exploración de redes, selección de banda y parseo del CSV de airodump (`exploreNetworks`, `_parseAirodumpCsv`). |
| [showClients.py](utilitis/showClients.py) | Listado y selección de clientes asociados (`showClients`, `selectClient`, `_parseStations`). |
| [recon.py](utilitis/recon.py) | Mapa de reconocimiento: escaneo único, grafo force-directed autocontenido (HTML/JS sin CDN) servido en `127.0.0.1` y actualizado en vivo (`reconMap`, `_liveScan`, `_parseReconCsv`). |
| [wifiSecurity.py](utilitis/wifiSecurity.py) | Clasificación del modo de seguridad de una red (`classifySecurity`, `SecurityProfile`). |
| [bands.py](utilitis/bands.py) | Clasificación de banda 2.4/5/6 GHz por frecuencia o canal y flag `--band` de airodump. |
| [hiddenSsid.py](utilitis/hiddenSsid.py) | Revelado de ESSID ocultos forzando la reasociación (`revealEssid`). |

### Ataques

| Módulo | Responsabilidad |
|--------|-----------------|
| [attacks.py](utilitis/attacks.py) | Deauth (masiva y a cliente), captura de handshake y PMKID. |
| [validate.py](utilitis/validate.py) | Validación real del handshake combinando cowpatty, tshark y aircrack-ng (`verifyHandshake`, `HandshakeReport`). |
| [wps.py](utilitis/wps.py) | Escaneo WPS (`wash`) y ataques Pixie-Dust / bruteforce (`reaver`, `bully`). |
| [wep.py](utilitis/wep.py) | Suite WEP guiada: fake auth, ARP replay, chopchop, fragmentation y ataques sin cliente. |
| [eviltwin.py](utilitis/eviltwin.py) | Evil Twin / rogue AP con `hostapd` + `dnsmasq`, portal cautivo por plantillas o NAT. |
| [enterprise.py](utilitis/enterprise.py) | Auditoría WPA-Enterprise / EAP con `hostapd-wpe` y crack de los hashes MSCHAPv2. |
| [wpa3.py](utilitis/wpa3.py) | Auditoría de robustez WPA3/SAE: análisis, PMF, downgrade, captura SAE, DoS y Dragonblood. |
| [arpspoof.py](utilitis/arpspoof.py) | ARP spoofing / MITM en la LAN (modo managed): envenenamiento bidireccional, one-way y subred. |
| [autoattacks.py](utilitis/autoattacks.py) | Cadenas automatizadas: handshake+crack, PMKID+crack, Evil Twin y MITM ARP. |
| [dos.py](utilitis/dos.py) | Pruebas de estrés/resiliencia con `mdk4`. |

### Capturas, cracking y defensa

| Módulo | Responsabilidad |
|--------|-----------------|
| [crack.py](utilitis/crack.py) | Cracking por CPU (`aircrack-ng`) y GPU (`hashcat`, formato 22000), con diccionario/reglas/máscara y sesiones reanudables. |
| [capturesMgr.py](utilitis/capturesMgr.py) | Gestor del directorio `captures/`: listar, borrar y renombrar. |
| [auditReport.py](utilitis/auditReport.py) | Análisis de una captura (hash SHA-256, estado del handshake, PMKID) y generación de informe en texto. |
| [hardening.py](utilitis/hardening.py) | Recomendaciones defensivas según el perfil de seguridad observado. |
| [defense.py](utilitis/defense.py) | Lógica de detección defensiva (rogue AP y tormentas de deauth), separada para poder probarla. |
| [probes.py](utilitis/probes.py) | Recolección de probe requests y reconstrucción de la PNL (`aggregateProbes`, `clientPnl`, exportación CSV/JSON). |
| [wardriving.py](utilitis/wardriving.py) | Wardriving geolocalizado y exportación a WiGLE CSV (`buildWigleCsv`, `parseGpsdTpv`, `readGpsFix`). |

### Diagnóstico y gestión

| Módulo | Responsabilidad |
|--------|-----------------|
| [precheck.py](utilitis/precheck.py) | Diagnóstico del entorno: OS, root, dependencias, GUI/terminal, interfaz monitor y permisos de escritura. |
| [plugins.py](utilitis/plugins.py) | Loader de plugins desde `plugins/` (`discoverPlugins`, `pluginsMenu`). |
| [updater.py](utilitis/updater.py) | Lógica de versión (`parseVersion`, `compareVersions`, `getRemoteVersion`) y actualización por `git pull --ff-only`. |

## Configuración y estado

- **Idioma:** variable de entorno `AIRCRACK_LANG` (`es` por defecto, `en`
  disponible). Se puede cambiar en caliente con `i18n.setLanguage`.
- **Interfaz en modo monitor:** se guarda en `config/monitorIface.txt`
  (UTF-8). Si el fichero no se puede leer, `loadMonitorIface` devuelve «sin
  interfaz» en lugar de propagar la excepción.
- **Log de eventos:** `config/monitorLog.txt`, con niveles (`DEBUG`, `INFO`,
  `OK`, `WARN`, `ERROR`), eco opcional a consola y rotación cuando crece.
- **Capturas y salidas:** todo va a `captures/` (handshakes `.cap`/`.pcapng`,
  informes, `probes.csv`/`probes.json`, `wardriving_*.wigle.csv` y
  `session_*.json`).
- **Diccionarios:** `wordlists/`; `crack.py` prioriza el `rockyou.txt` incluido y,
  si no, rutas habituales de las distribuciones de auditoría.

`config/monitorIface.txt`, `config/monitorLog.txt`, `captures/` y los
diccionarios están excluidos del control de versiones (ver [.gitignore](.gitignore)).

## Formatos de datos

### Resumen de sesión (`captures/session_*.json`)

Producido por [session.py](utilitis/session.py). Documento estable y
autodescriptivo, reescrito entero en cada hito:

```json
{
  "schema": "aircrackmanager/session/1",
  "sessionId": "session_20261230_101500",
  "startedAt": "2026-12-30T10:15:00",
  "updatedAt": "2026-12-30T10:42:11",
  "durationSeconds": 1631,
  "eventCount": 2,
  "events": [
    { "at": "2026-12-30T10:16:03", "event": "target-selected",
      "essid": "MiRed", "bssid": "AA:BB:CC:DD:EE:FF", "channel": "6" }
  ]
}
```

### PNL inversa (`captures/probes.json`)

Producido por [probes.py](utilitis/probes.py):

```json
{
  "schema": "aircrackmanager/probes/1",
  "byEssid": { "CafeWiFi": ["AA:BB:CC:11:22:33"] },
  "byClient": { "AA:BB:CC:11:22:33": ["CafeWiFi", "Casa"] }
}
```

También `probes.csv` con columnas `essid,clientes,macs`.

### WiGLE CSV (`captures/wardriving_*.wigle.csv`)

Formato `WigleWifi-1.4`, aceptado por [wigle.net](https://wigle.net) y Kismet.
Una línea de cabecera de aplicación, luego las columnas `MAC,SSID,AuthMode,
FirstSeen,Channel,RSSI,CurrentLatitude,CurrentLongitude,AltitudeMeters,
AccuracyMeters,Type`. Sin GPS, las columnas de posición quedan en blanco.

### Hash de GPU

El PMKID y, opcionalmente, el handshake se convierten al **formato hashcat
22000** (`hcxpcapngtool`) para crackear con `hashcat -m 22000`.

## Sistema de plugins

El loader [plugins.py](utilitis/plugins.py) descubre cada `.py` de `plugins/`
(ignora los que empiezan por `_`) que exponga:

- un diccionario `PLUGIN` con `name` y `description`;
- una función `run(context: dict)`.

El `context` que recibe cada plugin incluye `target` (red seleccionada),
`monitor_iface` y `captures_dir`. Un plugin que falle no bloquea el menú. Los
plugins incluidos son **defensivos**: observan el aire (rogue AP, tormentas de
deauth) y no atacan. La lógica de detección vive en
[defense.py](utilitis/defense.py) para poder probarla sin hardware.

## Internacionalización

[i18n.py](utilitis/i18n.py) usa las cadenas en español como clave canónica:
`t("Activar modo monitor")` devuelve la propia cadena en español y su traducción
cuando el idioma es otro. El catálogo `en` está parcialmente poblado; cualquier
cadena ausente cae a español, así que una traducción incompleta nunca rompe la
interfaz.

## Seguridad de la ejecución

Como la herramienta corre como root y construye comandos que se ejecutan en
terminales externas (`bash -c`), interpolando valores del escaneo (BSSID, canal,
MAC) y rutas:

- Los valores del escaneo y el nombre de interfaz se **validan en el límite**
  (`isValidMac`, `isValidBssid`, `isValidChannel`, `isValidIface`) antes de
  usarse.
- Las rutas (capturas, diccionarios, configuraciones generadas de `dnsmasq`,
  `hostapd`, portal cautivo, captura WPA3/SAE y downgrade) se **escapan con
  `shlex.quote`** (`shQuote`).
- El ESSID se escapa al generar el HTML del mapa de reconocimiento para evitar
  inyección de HTML o ruptura del `<script>`.

Estas medidas evitan la inyección de comandos cuando un valor contiene
caracteres especiales del shell.

## Pruebas

Las pruebas están en [tests/](tests/) y cubren las partes deterministas, sin
tocar hardware ni red:

```bash
pip install -r requirements-dev.txt
pytest
ruff check .
mypy
```

Áreas cubiertas: validadores de entrada, puntuación y clasificación de seguridad,
parseo del CSV de airodump, resolución de fabricante por OUI, grafo y escapado
HTML del mapa, revelado de SSID oculto, generación del `hostapd.conf` del
downgrade WPA3, bandas, cracking por hashcat, defensa (rogue AP / deauth flood),
i18n, rotación del log, probes, sesión y wardriving.

`mypy` se aplica solo a los módulos nuevos ya tipados (ver `files` en
[pyproject.toml](pyproject.toml)); el código heredado se irá incorporando.
[conftest.py](conftest.py) añade la raíz del proyecto al `sys.path` para que los
tests importen los módulos directamente.

## Compilación y empaquetado

No hay paso de compilación: la herramienta se ejecuta directamente con
`python3`. [pyproject.toml](pyproject.toml) declara los metadatos
(`setuptools`), sin dependencias de ejecución (`dependencies = []`), con el
extra `dev` para las herramientas de desarrollo y un script de consola
`aircrackmanager = "AircrackManager:main"`. La versión de empaquetado se mantiene
en sincronía con `AircrackManager.__version__`.

## Publicación de versiones

1. Sube `main` con los cambios.
2. Actualiza `__version__` en [AircrackManager.py](AircrackManager.py) y añade la
   entrada correspondiente en [CHANGELOG.md](CHANGELOG.md).
3. Crea y empuja una etiqueta `vX.Y.Z`.
4. El workflow [release.yml](.github/workflows/release.yml) valida que el tag
   coincide con `__version__`, extrae las notas del CHANGELOG y crea la release
   **en borrador** con el título `AircrackManager X.Y.Z` (sin «v»).
5. Revisa el borrador y publícalo a mano.

El CI ([ci.yml](.github/workflows/ci.yml)) ejecuta `ruff`, `mypy` y `pytest` en
Python 3.9–3.12 en cada push y pull request.

---

<p align="center">Developed with ❤ by <a href="https://github.com/FranciscoFdez05">Francisco</a></p>
