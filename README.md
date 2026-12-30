<p align="center">
	<a href="README.md"><img src="https://img.shields.io/badge/Espa%C3%B1ol-238636?style=for-the-badge" alt="Español (idioma actual)" /></a>
	<a href="README.en.md"><img src="https://img.shields.io/badge/English-30363D?style=for-the-badge" alt="Read in English" /></a>
</p>

<h1 align="center">AircrackManager</h1>

<p align="center">
	<a href="https://github.com/FranciscoFdez05/AircrakManager/releases/latest"><img src="https://img.shields.io/badge/versi%C3%B3n-1.1.0-3DDC97" alt="Versión 1.1.0" /></a>
	<img src="https://img.shields.io/github/actions/workflow/status/FranciscoFdez05/AircrakManager/ci.yml?branch=main&label=CI&logo=github" alt="Estado del CI" />
	<a href="LICENSE"><img src="https://img.shields.io/badge/licencia-GPL--3.0-blue" alt="Licencia GPL-3.0" /></a>
</p>

<p align="center">
	<img src="https://img.shields.io/badge/Linux-requerido-E95420" alt="Requiere Linux" />
	<img src="https://img.shields.io/badge/Python-3.9%20%7C%203.10%20%7C%203.11%20%7C%203.12-3776AB" alt="Python 3.9 a 3.12" />
	<img src="https://img.shields.io/badge/aircrack--ng-suite-1D2951" alt="Suite aircrack-ng" />
</p>

AircrackManager es un gestor interactivo por consola para auditar redes WiFi en
Linux. Envuelve la suite `aircrack-ng` y las herramientas del sistema (`iw`,
`ip`, y según el ataque `hostapd`, `reaver`, `hashcat`...) en un menú único que
cubre todo el flujo de una auditoría: activar el modo monitor, explorar redes,
capturar handshakes, lanzar ataques, crackear capturas y, también, detectar
ataques contra la red propia. Está pensado para pentesters, estudiantes de
seguridad y administradores que auditan su propia infraestructura.

> [!WARNING]
> Úsala solo en auditorías autorizadas y con fines educativos, sobre redes
> propias o para las que tengas permiso explícito y por escrito. El uso no
> autorizado de estas técnicas puede ser ilegal. Las opciones de Evil Twin,
> deauth, DoS y estrés son disruptivas: no las lances sin autorización expresa.

> [!NOTE]
> AircrackManager es un proyecto independiente. No es un producto oficial de
> Aircrack-ng ni está respaldado por ese proyecto.

## 📸 Vista previa

El menú principal agrupa todas las fases de la auditoría en dos columnas, con el
estado en vivo de la interfaz, el modo monitor y el objetivo seleccionado:

<p align="center">
	<img src="assets/menu.png" alt="Menú principal de AircrackManager" width="820" />
</p>

## ✨ Características ✨

- **Menú interactivo por consola** sobre `aircrack-ng`, `iw` e `ip`, con estado
  en vivo de la interfaz, el modo monitor y el objetivo seleccionado.
- **Modo monitor** activable y desactivable, con randomización opcional de la
  MAC (`macchanger`).
- **Reconocimiento:** exploración de redes con fabricante por OUI y banda
  (2.4 / 5 GHz), listado de clientes asociados y escaneo de redes con WPS
  activo (`wash`).
- **Mapa de reconocimiento en vivo:** grafo interactivo de redes y clientes que
  se actualiza en el navegador según aparecen, servido en `127.0.0.1`, con modo
  pasivo o avanzado (revela redes ocultas forzando la reasociación).
- **Captura de handshake WPA/WPA2** (airodump + deauth) con **validación real**
  de la captura combinando `cowpatty`, `tshark` y `aircrack-ng`.
- **Ataque PMKID sin clientes** (`hcxdumptool` → formato hashcat 22000).
- **Deautenticación** masiva (broadcast) o dirigida a un cliente concreto.
- **Ataques WPS:** Pixie-Dust y bruteforce de PIN (`reaver`, `bully`).
- **Suite WEP guiada:** ARP replay, chopchop, fragmentation, caffe-latte y hirte.
- **Evil Twin / AP falso** con portal cautivo por plantillas o modo NAT.
- **Auditoría WPA-Enterprise / EAP** con RADIUS falso (`hostapd-wpe`, `asleap`).
- **Auditoría de robustez WPA3 / SAE:** clasificación del modo, veredicto PMF,
  downgrade de modo transición, captura del intercambio SAE, DoS de commits SAE
  e información de Dragonblood.
- **Ataques automatizados:** cadenas completas de handshake + crack, PMKID +
  crack, Evil Twin y MITM ARP.
- **ARP spoofing / MITM** en la red local (modo *managed*).
- **Cracking de capturas** por CPU (`aircrack-ng`) o GPU (`hashcat`, formato
  22000), con sesiones reanudables (`--restore`).
- **Wardriving** geolocalizado con exportación a WiGLE CSV (GPS vía `gpsd`).
- **Recolección de probe requests** para reconstruir la PNL de los clientes
  cercanos (pasivo).
- **Plugins defensivos:** detector de rogue AP / Evil Twin y detector de
  tormentas de deauth (solo observan, no atacan).
- **Utilidades:** pruebas de estrés (`mdk4`), gestor de capturas, informe de
  auditoría, recomendaciones de hardening, panel de dependencias, test de
  inyección, precheck del entorno, actualizador por `git pull` y resumen de
  sesión en JSON.
- **Interfaz en español e inglés** (`AIRCRACK_LANG=en`, traducción parcial de
  menús).

## 🖥 Requisitos

### Para usarlo

- **Linux** con una tarjeta WiFi compatible con **modo monitor** (e inyección
  para los ataques activos). La herramienta no arranca en otros sistemas.
- **Python 3.9 o superior** (solo biblioteca estándar; sin dependencias de PyPI).
- Un **emulador de terminal gráfico** para las ventanas externas de escaneo y
  ataque: `gnome-terminal`, `mate-terminal`, `xfce4-terminal`, `konsole`,
  `xterm` o cualquier `x-terminal-emulator`.
- Para el **Evil Twin** con deauth simultáneo y para el **downgrade WPA3** se
  recomiendan **dos interfaces** WiFi (una en modo AP y otra en monitor); el
  Evil Twin en modo NAT necesita además una interfaz con salida a internet.

**Herramientas esenciales** (flujo base: monitor, escaneo y handshake). Sin
ellas la funcionalidad principal no arranca:

```bash
sudo apt install aircrack-ng iw iproute2
```

| Herramienta | Paquete apt | Para qué se usa |
|-------------|-------------|-----------------|
| `airodump-ng` | `aircrack-ng` | Escaneo de redes y captura de tráfico/handshake |
| `aireplay-ng` | `aircrack-ng` | Deautenticación e inyección de paquetes |
| `aircrack-ng` | `aircrack-ng` | Cracking de claves WEP/WPA por CPU |
| `packetforge-ng` | `aircrack-ng` | WEP: forjar paquetes ARP desde el keystream |
| `iw` | `iw` | Gestión de la interfaz inalámbrica (modo monitor) |
| `ip` | `iproute2` | Gestión de la interfaz y enrutado |

**Herramientas opcionales.** Cada ataque avisa si le falta la suya; instala solo
las que vayas a usar. La opción **24** del menú muestra el estado de todas:

```bash
sudo apt install reaver bully hcxdumptool hcxtools hashcat \
                 hostapd dnsmasq hostapd-wpe asleap \
                 mdk4 macchanger dsniff tshark cowpatty \
                 gpsd-clients ieee-data
```

| Categoría | Herramienta | Paquete apt | Para qué se usa |
|-----------|-------------|-------------|-----------------|
| WPS | `wash` | `reaver` | Escaneo de redes con WPS activo |
| WPS | `reaver` | `reaver` | Ataque WPS: Pixie-Dust y bruteforce de PIN |
| WPS | `bully` | `bully` | Ataque WPS alternativo a reaver |
| PMKID | `hcxdumptool` | `hcxdumptool` | Captura de PMKID sin clientes conectados |
| PMKID | `hcxpcapngtool` | `hcxtools` | Conversión de la captura al formato hashcat 22000 |
| Cracking | `hashcat` | `hashcat` | Cracking por GPU (formato 22000) |
| Evil Twin | `hostapd` | `hostapd` | Levantar el AP falso (gemelo) |
| Evil Twin | `dnsmasq` | `dnsmasq` | Servidor DHCP/DNS del portal cautivo |
| Enterprise | `hostapd-wpe` | `hostapd-wpe` | RADIUS falso y captura de credenciales EAP |
| Enterprise | `asleap` | `asleap` | Crack de MSCHAPv2 capturado (alternativo) |
| WPA3 | `tshark` | `tshark` | PMF/MFP en beacons, EAPOL del handshake y deauth flood |
| WPA3 | `dragondrain` | *(compilar)* | DoS por flood de commits SAE (no empaquetado) |
| Validación | `cowpatty` | `cowpatty` | Verificar que el handshake capturado está completo (opción 8) |
| Estrés | `mdk4` | `mdk4` | Pruebas de estrés y resiliencia (beacon/DoS) |
| MITM LAN | `arpspoof` | `dsniff` | ARP spoofing / MITM en la red local (managed) |
| Anonimato | `macchanger` | `macchanger` | Randomizar la MAC de la interfaz |
| Wardriving | `gpspipe` | `gpsd-clients` | Posición GPS (gpsd) para geolocalizar el escaneo (opción 30) |
| Fabricante | *(fichero OUI)* | `ieee-data` | Mostrar el fabricante de cada MAC por su OUI |

- **OUI / fabricante:** basta el fichero de `ieee-data`; si no está, también lo
  genera `sudo airodump-ng-oui-update`. Sin él, la columna de fabricante queda
  vacía y el resto funciona igual.
- **`dragondrain`** (DoS del SAE en WPA3) no viene empaquetado: hay que compilar
  [`vanhoefm/dragondrain-and-time`](https://github.com/vanhoefm/dragondrain-and-time).
  Si no está, la opción usa `mdk4` como aproximación claramente etiquetada.

### Para desarrollarlo

- `pytest`, `ruff` y `mypy`, fijados en
  [requirements-dev.txt](requirements-dev.txt). No hacen falta para ejecutar la
  herramienta.

## 📦 Guía de instalación ⚙

No hay instaladores ni paquetes publicados: la herramienta se ejecuta desde un
clon del repositorio.

1. Clona el repositorio:

   ```bash
   git clone https://github.com/FranciscoFdez05/AircrakManager.git
   cd AircrakManager
   ```

2. Instala las herramientas del sistema (ver [Requisitos](#-requisitos)):

   ```bash
   sudo apt install aircrack-ng iw iproute2
   ```

3. Ejecuta la herramienta (pide `sudo` automáticamente si no lo tiene):

   ```bash
   sudo python3 AircrackManager.py
   ```

Para actualizar a una versión posterior, usa la **opción 27** del menú (`git
pull --ff-only` tras comprobar que no hay cambios locales) o ejecuta `git pull`
manualmente.

## 📋 Guía de uso 🕹

```bash
sudo python3 AircrackManager.py
```

El menú está agrupado por fase de la auditoría. Las opciones de ataque a la red
requieren haber seleccionado un objetivo (opción 4) con el modo monitor activo.

**Interfaz y reconocimiento**

| Opción | Acción |
|--------|--------|
| 1 | Activar modo monitor (opcionalmente randomiza la MAC) |
| 2 | Desactivar modo monitor (volver a *managed*) |
| 3 | Mostrar redes en una terminal externa (visual) |
| 4 | Explorar redes y seleccionar un objetivo (con fabricante por OUI y banda 2.4/5 GHz) |
| 5 | Ver los clientes conectados a la red seleccionada (con fabricante por OUI) |
| 6 | Mapa de reconocimiento en vivo (grafo interactivo de redes y clientes) |
| 7 | Escanear redes con WPS activo (`wash`) |

**Ataques a la red** (requieren objetivo)

| Opción | Acción |
|--------|--------|
| 8 | Capturar handshake WPA/WPA2 (airodump + deauth); valida la captura |
| 9 | Ataque PMKID sin clientes (`hcxdumptool`) |
| 10 | Deautenticación masiva / broadcast contra el AP |
| 11 | Ataque WPS: Pixie-Dust / bruteforce (`reaver`, `bully`) |
| 12 | Suite WEP: ARP replay, chopchop, fragmentation, caffe-latte, hirte |
| 13 | Evil Twin / AP falso (portal cautivo por plantillas o NAT) |
| 14 | Auditoría WPA-Enterprise / EAP (RADIUS falso con `hostapd-wpe`) |
| 15 | Auditoría WPA3 / SAE: pruebas de robustez |

**Ataque a cliente, LAN y automatización**

| Opción | Acción |
|--------|--------|
| 16 | Deautenticar un cliente concreto de la red |
| 17 | ARP spoofing / MITM en la red local (modo *managed*) |
| 19 | Ataques automatizados: cadenas completas |

**Capturas y cracking**

| Opción | Acción |
|--------|--------|
| 18 | Crackear una captura (`aircrack-ng` o `hashcat`) |
| 21 | Gestionar capturas (listar / borrar / renombrar) |
| 22 | Analizar una captura y generar informe de auditoría |

**Diagnóstico, defensa y gestión**

| Opción | Acción |
|--------|--------|
| 20 | Pruebas de estrés/resiliencia (`mdk4`) |
| 23 | Recomendaciones de hardening del objetivo |
| 24 | Estado de dependencias del sistema |
| 25 | Test de inyección de la interfaz (`aireplay-ng --test`) |
| 26 | Diagnóstico / precheck del entorno |
| 27 | Buscar actualizaciones / actualizar (`git pull`) |
| 28 | Ver / detener los ataques en segundo plano |
| 29 | Menú de plugins (defensivo) |
| 30 | Wardriving: escaneo geolocalizado y exportación a WiGLE CSV |
| 31 | Recolección de probe requests (PNL de los clientes) |
| 32 | Ver el resumen de la sesión actual |
| 0 | Salir (ofrece desactivar el modo monitor) |

### Primeros pasos

1. Activa el modo monitor (opción **1**); si lo necesitas, randomiza la MAC.
2. Explora las redes y selecciona un objetivo (opción **4**).
3. Lanza el ataque adecuado (handshake, PMKID, WPS...).
4. Crackea la captura resultante (opción **18**) con el diccionario incluido o
   el que indiques.
5. Revisa el resumen de la sesión (opción **32**) para el informe.

### Ataques automatizados (opción 19)

Encadenan un flujo completo con mínima intervención, reutilizando los módulos
anteriores:

- **Auto handshake WPA/WPA2 + crack:** captura con deauth continuo, detecta el
  handshake y lo crackea con el diccionario incluido.
- **Auto PMKID + crack:** captura sin clientes, conversión a formato 22000 y
  crackeo con hashcat.
- **Evil Twin automatizado:** deauth continuo de la red real mientras se levanta
  el AP gemelo con portal cautivo.
- **MITM ARP automatizado:** activa `ip_forward` y monta el envenenamiento ARP
  bidireccional objetivo ↔ gateway en un paso.

Los tres primeros requieren objetivo y modo monitor; el MITM ARP trabaja en modo
*managed*. Todos son disruptivos.

### Auditoría WPA3 / SAE (opción 15)

WPA3 no se crackea offline por diccionario como WPA2, así que estas pruebas
miden robustez en lugar de recuperar la passphrase:

- **Analizar objetivo:** clasifica el modo (SAE puro, transición WPA2/WPA3,
  Enterprise) y explica la superficie real.
- **Resistencia a deauth (PMF):** lee el beacon con `tshark` para dar un
  veredicto objetivo (PMF obligatorio / soportado / ausente) y lanza un deauth
  continuo para confirmarlo (gestionable desde la opción 28).
- **Downgrade de modo transición:** rogue AP solo-WPA2 con el mismo ESSID para
  que un cliente compatible se degrade y entregue un handshake WPA2 crackeable.
  Necesita **dos interfaces**.
- **Captura del intercambio SAE:** para documentación y análisis.
- **DoS del SAE:** flood de commits SAE con `dragondrain` (CVE-2019-9495); si no
  está, usa `mdk4` como aproximación etiquetada (gestionable desde la opción 28).
- **Dragonblood:** información sobre los canales laterales (CVE-2019-9494/9496),
  ya parcheados en implementaciones modernas; no ejecuta el ataque.

### Validación de handshake y sesiones de cracking

- La captura de handshake (opción 8) no se fía solo del contador de
  `airodump-ng`: valida la captura combinando `cowpatty -c` (handshake
  completo), `tshark` (mensajes EAPOL del 4-way) y `aircrack-ng`, y da un
  veredicto con la fuente más fiable disponible.
- El cracking por GPU (opción 18 → hashcat) lanza cada ataque con un nombre de
  **sesión** determinista y lo puede **reanudar** con `--restore`, además de los
  modos diccionario, reglas y máscara.

### Wardriving y recolección de probes

- **Opción 30 (wardriving):** captura redes de forma pasiva y, si hay GPS vía
  `gpsd` (`gpspipe`), etiqueta cada red con sus coordenadas. Exporta a
  `captures/wardriving_*.wigle.csv` en formato `WigleWifi-1.4`, que aceptan
  directamente [wigle.net](https://wigle.net) y Kismet. Sin GPS el CSV se genera
  igual como inventario, con las coordenadas en blanco.
- **Opción 31 (probe requests / PNL):** escucha de forma pasiva las sondas que
  emiten los clientes cercanos y reconstruye su *Preferred Network List*. Guarda
  `captures/probes.csv` y `captures/probes.json`.

### Plugins defensivos (opción 29)

Además del inventario de capturas de ejemplo:

- **Rogue AP / Evil Twin detector:** señala ESSID que aparecen con varios BSSID,
  fabricantes (OUI) o cifrados incoherentes. Si hay un objetivo seleccionado, su
  BSSID se trata como legítimo y cualquier suplantación se marca como alerta.
- **Deauth flood detector:** escucha tramas de deautenticación con `tshark` y
  avisa de ráfagas sostenidas (patrón de un ataque de deauth o DoS).

Ninguno ataca: solo observan el aire. Puedes añadir los tuyos dejando un `.py`
en `plugins/` con un dict `PLUGIN` y una función `run(context)`.

### Idioma

La interfaz está en español por defecto. Conmuta a inglés exportando
`AIRCRACK_LANG=en` antes de arrancar (traducción parcial de menús; las cadenas
sin traducir caen a español).

### Limitaciones y problemas frecuentes

- **Solo Linux:** en otros sistemas la herramienta no arranca.
- **Necesita root:** se re-ejecuta con `sudo` automáticamente.
- **Sin entorno gráfico** (`DISPLAY`/`WAYLAND`), los escaneos corren en modo
  headless/por tiempo; usa la opción **26** para diagnosticarlo.
- **Tarjeta sin modo monitor o sin inyección:** usa la opción **25** para probar
  la inyección antes de un ataque activo.

### Documentación

- [Documentación completa](DOCUMENTACION.md)
- [Historial de cambios](CHANGELOG.md)

## 🤝 Contribuciones 🤝

1. Haz un fork y crea una rama para tu cambio.
2. Instala las dependencias de desarrollo y pasa las comprobaciones antes de
   abrir el Pull Request:

   ```bash
   pip install -r requirements-dev.txt
   ruff check .      # linter
   mypy              # tipos (módulos nuevos; ver pyproject.toml)
   pytest            # tests
   ```

   Los tests cubren las partes deterministas (validadores, puntuación y
   clasificación de seguridad, parseo de CSV, OUI, grafo del mapa, SSID oculto,
   WPA3, wardriving, probes, sesión...), sin tocar hardware ni red.
3. El CI ([GitHub Actions](.github/workflows/ci.yml)) repite `ruff`, `mypy` y
   `pytest` sobre Python 3.9–3.12 en cada push y pull request.

**Publicación de una versión:** sube `main`, actualiza `__version__` en
[AircrackManager.py](AircrackManager.py) y la entrada del
[CHANGELOG](CHANGELOG.md), y crea una etiqueta `vX.Y.Z`. El workflow
[release.yml](.github/workflows/release.yml) valida que la etiqueta coincide con
`__version__`, extrae las notas del CHANGELOG y crea la release en borrador para
revisarla y publicarla a mano.

## 📜 Licencia

Este proyecto se distribuye bajo la **GNU General Public License v3.0**. El texto
completo está en el archivo [LICENSE](LICENSE).

© 2026 FranciscoFdez05

Este programa es software libre: puedes redistribuirlo y/o modificarlo bajo los
términos de la GPL v3 publicada por la Free Software Foundation. Se distribuye
con la esperanza de que sea útil, pero **SIN NINGUNA GARANTÍA**; ni siquiera la
garantía implícita de COMERCIABILIDAD o IDONEIDAD PARA UN PROPÓSITO PARTICULAR.

AircrackManager invoca herramientas de terceros (`aircrack-ng`, `hostapd`,
`reaver`, `hashcat`...), cada una con su propia licencia; esta herramienta no las
incluye ni las redistribuye.

---

<p align="center">Developed with ❤ by <a href="https://github.com/FranciscoFdez05">Francisco</a></p>
