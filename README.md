# AircrackManager

**Versión 1.0.1** — historial de cambios en [CHANGELOG.md](CHANGELOG.md).

Gestor interactivo por consola para auditoría de redes WiFi en Linux. Envuelve
la suite `aircrack-ng` (`airodump-ng`), junto con `iw` e `ip`, en un menú
sencillo para activar el modo monitor, explorar redes y listar clientes.

> ⚠️ **Uso responsable.** Esta herramienta es para auditorías de seguridad
> autorizadas y con fines educativos sobre redes propias o para las que tengas
> permiso explícito. El uso no autorizado puede ser ilegal.

## Requisitos

### Entorno

- Linux con una tarjeta WiFi compatible con **modo monitor** (e inyección para
  los ataques activos).
- **Python 3** (ver dependencias de desarrollo en [requirements.txt](requirements.txt)).
- Un **emulador de terminal gráfico** para las ventanas externas de escaneo y
  ataque: `gnome-terminal`, `mate-terminal`, `xfce4-terminal`, `konsole`,
  `xterm` o cualquier `x-terminal-emulator`.
- Para el **Evil Twin** con deauth simultáneo y para el **downgrade WPA3** se
  recomiendan **dos interfaces** WiFi (una en modo AP y otra en monitor); el
  Evil Twin en modo NAT necesita además una interfaz con salida a internet.

### Herramientas esenciales

Imprescindibles para el flujo base (modo monitor, escaneo y captura de
handshake). Sin ellas la herramienta no arranca su funcionalidad principal:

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

### Herramientas opcionales

Cada ataque avisa si le falta su herramienta; instala solo las que vayas a
usar. La opción **17** del menú muestra el estado de todas:

```bash
sudo apt install reaver bully hcxdumptool hcxtools hashcat \
                 hostapd dnsmasq hostapd-wpe asleap \
                 mdk4 macchanger dsniff tshark ieee-data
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
| WPA3 | `tshark` | `tshark` | Detección de PMF/MFP leyendo los beacons |
| WPA3 | `dragondrain` | *(compilar)* | DoS por flood de commits SAE (no empaquetado) |
| Estrés | `mdk4` | `mdk4` | Pruebas de estrés y resiliencia (beacon/DoS) |
| MITM LAN | `arpspoof` | `dsniff` | ARP spoofing / MITM en la red local (managed) |
| Anonimato | `macchanger` | `macchanger` | Randomizar la MAC de la interfaz |
| Fabricante | *(fichero OUI)* | `ieee-data` | Mostrar el fabricante de cada MAC por su OUI |

Notas sobre las opcionales:

- **OUI / fabricante:** basta con el fichero de `ieee-data`; si no está, también
  lo genera `sudo airodump-ng-oui-update`. Sin él, la columna de fabricante
  queda vacía y el resto funciona igual.
- **`dragondrain`** (DoS del SAE en WPA3) no viene empaquetado: hay que compilar
  [`vanhoefm/dragondrain-and-time`](https://github.com/vanhoefm/dragondrain-and-time).
  Si no está, la opción usa `mdk4` como aproximación claramente etiquetada.

## Uso

```bash
sudo python3 AircrackManager.py
```

El script solicita privilegios de superusuario automáticamente si no los tiene.

### Menú

Las opciones están agrupadas por fase de la auditoría. Las de la sección de
ataque a la red requieren haber seleccionado un objetivo (opción 4) con el modo
monitor activo.

**Interfaz y reconocimiento**

| Opción | Acción |
|--------|--------|
| 1 | Activar modo monitor (opcionalmente randomiza la MAC) |
| 2 | Desactivar modo monitor (volver a *managed*) |
| 3 | Mostrar redes en una terminal externa (visual) |
| 4 | Explorar redes y seleccionar un objetivo (con fabricante por OUI) |
| 5 | Ver los clientes conectados a la red seleccionada (con fabricante por OUI) |
| 6 | Mapa de reconocimiento: redes y clientes en un grafo interactivo que se actualiza en vivo en el navegador según aparecen (servidor HTTP local en `127.0.0.1`). Cada cliente muestra fabricante (OUI), ESSIDs que sondea y primera/última vez visto. Al terminar guarda el informe estático en `captures/`. Modo normal (pasivo) o avanzado (revela redes ocultas con deauth + captura de reasociación) |
| 7 | Escanear redes con WPS activo (wash) |

**Ataques a la red** (requieren objetivo)

| Opción | Acción |
|--------|--------|
| 8 | Capturar handshake WPA/WPA2 (airodump + deauth) |
| 9 | Ataque PMKID sin clientes (hcxdumptool) |
| 10 | Deautenticación masiva / broadcast contra el AP |
| 11 | Ataque WPS: Pixie-Dust / bruteforce (reaver, bully) |
| 12 | Suite WEP: ARP replay, chopchop, fragmentation, caffe-latte, hirte |
| 13 | Evil Twin / AP falso (portal cautivo por plantillas o NAT) |
| 14 | Auditoría WPA-Enterprise / EAP (RADIUS falso con hostapd-wpe) |
| 15 | Auditoría WPA3 / SAE: pruebas de robustez (ver abajo) |

**Ataque a cliente, LAN y automatización**

| Opción | Acción |
|--------|--------|
| 16 | Deautenticar un cliente concreto de la red |
| 17 | ARP spoofing / MITM en la red local (modo *managed*) |
| 19 | Ataques automatizados: cadenas completas (ver abajo) |

**Capturas y cracking**

| Opción | Acción |
|--------|--------|
| 18 | Crackear una captura (aircrack-ng o hashcat) |
| 21 | Gestionar capturas (listar / borrar / renombrar) |
| 22 | Analizar una captura y generar informe de auditoría |

**Diagnóstico, defensa y gestión**

| Opción | Acción |
|--------|--------|
| 20 | Pruebas de estrés/resiliencia (mdk4) |
| 23 | Recomendaciones de hardening del objetivo |
| 24 | Estado de dependencias del sistema |
| 25 | Test de inyección de la interfaz (aireplay-ng --test) |
| 26 | Diagnóstico / precheck del entorno |
| 27 | Buscar actualizaciones / actualizar (git pull) |
| 28 | Ver / detener los ataques en segundo plano |
| 29 | Menú de plugins (defensivo) |
| 0 | Salir (ofrece desactivar el modo monitor) |

La opción **19** agrupa flujos encadenados de principio a fin con mínima
intervención, reutilizando los módulos anteriores:

- **Auto handshake WPA/WPA2 + crack:** captura con deauth continuo, detecta el
  handshake automáticamente y lo crackea con el diccionario incluido.
- **Auto PMKID + crack:** captura sin clientes, conversión a formato 22000 y
  crackeo con hashcat.
- **Evil Twin automatizado:** deauth continuo de la red real mientras se levanta
  el AP gemelo con portal cautivo.
- **MITM ARP automatizado:** activa `ip_forward` y monta el envenenamiento ARP
  bidireccional objetivo ↔ gateway en un solo paso.

Los tres primeros requieren objetivo (opción 4) y modo monitor; el MITM ARP
trabaja en modo *managed*. Todos son disruptivos: úsalos solo con autorización
expresa.

La opción **27** audita la robustez de redes **WPA3-SAE**. WPA3 no se crackea
offline por diccionario como WPA2, así que estas pruebas miden robustez en lugar
de recuperar la passphrase:

- **Analizar objetivo:** clasifica el modo (SAE puro, transición WPA2/WPA3,
  Enterprise) y explica la superficie real.
- **Resistencia a deauth (PMF):** lee el beacon con `tshark` para dar un
  veredicto objetivo (PMF obligatorio / soportado / ausente) y lanza un deauth
  continuo para confirmarlo. La prueba se gestiona desde la opción 28.
- **Downgrade de modo transición:** rogue AP solo-WPA2 con el mismo ESSID para
  que un cliente compatible se degrade y entregue un handshake WPA2 crackeable.
  Necesita **dos interfaces** (una en modo AP, otra en monitor).
- **Captura del intercambio SAE:** para documentación y análisis, no para
  crackeo offline.
- **DoS del SAE:** flood de commits SAE con `dragondrain` (CVE-2019-9495); si no
  está, usa `mdk4` como aproximación claramente etiquetada. Prueba de
  disponibilidad disruptiva, gestionable desde la opción 28.
- **Dragonblood:** información sobre los canales laterales (CVE-2019-9494/9496),
  ya parcheados en implementaciones modernas; no ejecuta el ataque.

`dragondrain` no viene empaquetado (hay que compilar
`vanhoefm/dragondrain-and-time`); el resto reutiliza `aircrack-ng`, `hostapd` y
`mdk4`. Todas las pruebas son para auditorías autorizadas.

Las capturas se guardan en `captures/` y pueden crackearse con la opción 18
(por CPU con aircrack-ng o por GPU con hashcat en formato 22000). Las opciones
**13 (Evil Twin)** y **20 (mdk4)** son disruptivas: úsalas solo con autorización
expresa.

## Estructura

```
AircrackManager.py       Punto de entrada y menú principal
utilitis/
  activeDisable.py       Modo monitor + randomización de MAC
  showNetworks.py        Escaneo y exploración de redes
  showClients.py         Listado y selección de clientes
  recon.py               Mapa de reconocimiento: grafo redes-clientes en HTML
  terminal.py            Utilidades para lanzar terminales externas
  common.py              Colores, rutas, chequeo de dependencias, canal
  attacks.py             Deauth, handshake y PMKID
  autoattacks.py         Ataques automatizados (cadenas handshake/PMKID/twin/MITM)
  wps.py                 Escaneo y ataques WPS (reaver / bully)
  wep.py                 Suite WEP guiada (ARP, chopchop, frag, clientless)
  eviltwin.py            Evil Twin / rogue AP + portal cautivo por plantillas
  enterprise.py          Auditoría WPA-Enterprise (hostapd-wpe, EAP)
  wpa3.py                Auditoría de robustez WPA3/SAE (PMF, downgrade, DoS SAE)
  wifiSecurity.py        Clasificación del modo de seguridad (WPA3/transición)
  hardening.py           Recomendaciones defensivas por red
  dos.py                 Pruebas de estrés con mdk4
  crack.py               Cracking con aircrack-ng y hashcat
  capturesMgr.py         Gestor del directorio de capturas
  updater.py             Buscar actualizaciones y actualizar (git pull)
plugins/
  portals/               Plantillas HTML de portal cautivo (una por archivo)
config/
  logEvent.py            Registro de eventos en monitorLog.txt
```

## Desarrollo y tests

Las dependencias de desarrollo están en
[requirements-dev.txt](requirements-dev.txt):

```bash
pip install -r requirements-dev.txt
pytest
```

Los tests cubren los validadores de entrada y la puntuación de seguridad
(funciones puras, sin tocar hardware ni red).

## Notas

- El estado de la interfaz en modo monitor se guarda en
  `config/monitorIface.txt`.
- Los eventos se registran en `config/monitorLog.txt`.
- Ambos archivos están excluidos del control de versiones.
- Los valores que vienen del escaneo (BSSID, canal, MAC de cliente) y el nombre
  de la interfaz se validan antes de interpolarse en los comandos, y las rutas
  se escapan con `shlex.quote`, para evitar inyección de comandos al ejecutarse
  como root.

## Licencia

Este proyecto se distribuye bajo la **GNU General Public License v3.0**. El
texto completo está en el archivo [LICENSE](LICENSE).

© 2026 FranciscoFdez05

Este programa es software libre: puedes redistribuirlo y/o modificarlo bajo los
términos de la GPL v3 publicada por la Free Software Foundation. Se distribuye
con la esperanza de que sea útil, pero **SIN NINGUNA GARANTÍA**; ni siquiera la
garantía implícita de COMERCIABILIDAD o IDONEIDAD PARA UN PROPÓSITO PARTICULAR.
