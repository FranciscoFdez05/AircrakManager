# AircrackManager

**Versión 1.0.0** — historial de cambios en [CHANGELOG.md](CHANGELOG.md).

Gestor interactivo por consola para auditoría de redes WiFi en Linux. Envuelve
la suite `aircrack-ng` (`airodump-ng`), junto con `iw` e `ip`, en un menú
sencillo para activar el modo monitor, explorar redes y listar clientes.

> ⚠️ **Uso responsable.** Esta herramienta es para auditorías de seguridad
> autorizadas y con fines educativos sobre redes propias o para las que tengas
> permiso explícito. El uso no autorizado puede ser ilegal.

## Requisitos

- Linux con una tarjeta WiFi compatible con modo monitor.
- Python 3.
- Dependencias del sistema (ver [requirements.txt](requirements.txt)):
  ```bash
  sudo apt install aircrack-ng iw iproute2 hcxdumptool hcxtools \
                   reaver bully hostapd hostapd-wpe dnsmasq mdk4 \
                   macchanger hashcat asleap tshark
  ```
  `aircrack-ng` ya incluye `airodump-ng`, `aireplay-ng`, `packetforge-ng` y
  `wash`. El resto son opcionales según el ataque: `hcxdumptool`/`hcxtools`
  (PMKID y export a hashcat), `reaver`/`bully` (WPS), `hostapd`/`dnsmasq`
  (Evil Twin), `hostapd-wpe`/`asleap` (auditoría WPA-Enterprise), `ieee-data`
  (fichero OUI para mostrar el fabricante de cada MAC; opcional, también lo
  genera `sudo airodump-ng-oui-update`), `mdk4`
  (estrés), `macchanger` (MAC aleatoria), `hashcat` (crack por GPU) y `tshark`
  (detección automática de PMF/MFP en la auditoría WPA3). Cada opción avisa si
  le falta una herramienta; la opción **17** muestra el estado.
- Un emulador de terminal gráfico (`gnome-terminal`, `mate-terminal`,
  `xfce4-terminal` o `x-terminal-emulator`).
- Para el **Evil Twin** con deauth simultáneo se recomiendan **dos interfaces**
  WiFi (una en modo AP, otra en monitor); el modo NAT necesita además una
  interfaz con salida a internet.

## Uso

```bash
sudo python3 AircrackManager.py
```

El script solicita privilegios de superusuario automáticamente si no los tiene.

### Menú

| Opción | Acción |
|--------|--------|
| 1 | Activar modo monitor (opcionalmente randomiza la MAC) |
| 2 | Desactivar modo monitor (volver a *managed*) |
| 3 | Mostrar redes en una terminal externa (visual) |
| 4 | Explorar redes y seleccionar un objetivo (con fabricante por OUI) |
| 5 | Ver los clientes conectados a la red seleccionada (con fabricante por OUI) |
| 6 | Capturar handshake WPA/WPA2 (airodump + deauth) |
| 7 | Ataque PMKID sin clientes (hcxdumptool) |
| 8 | Deautenticación masiva / broadcast contra el AP |
| 9 | Ataque WPS: Pixie-Dust / bruteforce (reaver, bully) |
| 10 | Suite WEP: ARP replay, chopchop, fragmentation, caffe-latte, hirte |
| 11 | Evil Twin / AP falso (portal cautivo por plantillas o NAT) |
| 25 | Auditoría WPA-Enterprise / EAP (RADIUS falso con hostapd-wpe) |
| 27 | Auditoría WPA3 / SAE: pruebas de robustez (ver abajo) |
| 12 | Deautenticar un cliente concreto de la red |
| 13 | Escanear redes con WPS activo (wash) |
| 14 | Crackear una captura (aircrack-ng o hashcat) |
| 15 | Pruebas de estrés/resiliencia (mdk4) |
| 16 | Gestionar capturas (listar / borrar / renombrar) |
| 17 | Estado de dependencias del sistema |
| 18 | Test de inyección de la interfaz (aireplay-ng --test) |
| 19 | Diagnóstico / precheck del entorno |
| 20 | Analizar una captura y generar informe de auditoría |
| 21 | Recomendaciones de hardening del objetivo |
| 22 | Menú de plugins (defensivo) |
| 23 | Ver / detener los ataques en segundo plano |
| 24 | ARP spoofing / MITM en la red local (modo *managed*) |
| 26 | Ataques automatizados: cadenas completas (ver abajo) |
| 28 | Mapa de reconocimiento: redes y clientes asociados en un grafo interactivo (HTML) |
| 0 | Salir (ofrece desactivar el modo monitor) |

La opción **26** agrupa flujos encadenados de principio a fin con mínima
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
  continuo para confirmarlo. La prueba se gestiona desde la opción 23.
- **Downgrade de modo transición:** rogue AP solo-WPA2 con el mismo ESSID para
  que un cliente compatible se degrade y entregue un handshake WPA2 crackeable.
  Necesita **dos interfaces** (una en modo AP, otra en monitor).
- **Captura del intercambio SAE:** para documentación y análisis, no para
  crackeo offline.
- **DoS del SAE:** flood de commits SAE con `dragondrain` (CVE-2019-9495); si no
  está, usa `mdk4` como aproximación claramente etiquetada. Prueba de
  disponibilidad disruptiva, gestionable desde la opción 23.
- **Dragonblood:** información sobre los canales laterales (CVE-2019-9494/9496),
  ya parcheados en implementaciones modernas; no ejecuta el ataque.

`dragondrain` no viene empaquetado (hay que compilar
`vanhoefm/dragondrain-and-time`); el resto reutiliza `aircrack-ng`, `hostapd` y
`mdk4`. Todas las pruebas son para auditorías autorizadas.

Las opciones 6-12 requieren haber seleccionado un objetivo (opción 4) con el
modo monitor activo. Las capturas se guardan en `captures/` y pueden crackearse
con la opción 14 (por CPU con aircrack-ng o por GPU con hashcat en formato
22000). Las opciones **11 (Evil Twin)** y **15 (mdk4)** son disruptivas: úsalas
solo con autorización expresa.

## Estructura

```
AircrackManager.py       Punto de entrada y menú principal
utilitis/
  activeDisable.py       Modo monitor + randomización de MAC
  showNetworks.py        Escaneo y exploración de redes
  showClients.py         Listado y selección de clientes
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

Los tests cubren las partes deterministas (funciones puras, sin tocar hardware
ni red): validadores de entrada, puntuación y clasificación de seguridad, el
parseo de los CSV de `airodump-ng`, la resolución de fabricante por OUI, el
grafo y el escapado HTML del mapa de reconocimiento, y la generación del
`hostapd.conf` de la auditoría WPA3.

## Notas

- El estado de la interfaz en modo monitor se guarda en
  `config/monitorIface.txt`.
- Los eventos se registran en `config/monitorLog.txt`.
- Ambos archivos están excluidos del control de versiones.
- Los valores que vienen del escaneo (BSSID, canal, MAC de cliente) y el nombre
  de la interfaz se validan antes de interpolarse en los comandos, y las rutas
  se escapan con `shlex.quote`, para evitar inyección de comandos al ejecutarse
  como root.
