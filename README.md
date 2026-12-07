# AircrackManager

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
                   macchanger hashcat asleap
  ```
  `aircrack-ng` ya incluye `airodump-ng`, `aireplay-ng`, `packetforge-ng` y
  `wash`. El resto son opcionales según el ataque: `hcxdumptool`/`hcxtools`
  (PMKID y export a hashcat), `reaver`/`bully` (WPS), `hostapd`/`dnsmasq`
  (Evil Twin), `hostapd-wpe`/`asleap` (auditoría WPA-Enterprise), `mdk4`
  (estrés), `macchanger` (MAC aleatoria) y `hashcat` (crack por GPU). Cada
  opción avisa si le falta una herramienta; la opción **17** muestra el estado.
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
| 4 | Explorar redes y seleccionar un objetivo |
| 5 | Ver los clientes conectados a la red seleccionada |
| 6 | Capturar handshake WPA/WPA2 (airodump + deauth) |
| 7 | Ataque PMKID sin clientes (hcxdumptool) |
| 8 | Deautenticación masiva / broadcast contra el AP |
| 9 | Ataque WPS: Pixie-Dust / bruteforce (reaver, bully) |
| 10 | Suite WEP: ARP replay, chopchop, fragmentation, caffe-latte, hirte |
| 11 | Evil Twin / AP falso (portal cautivo por plantillas o NAT) |
| 25 | Auditoría WPA-Enterprise / EAP (RADIUS falso con hostapd-wpe) |
| 12 | Deautenticar un cliente concreto de la red |
| 13 | Escanear redes con WPS activo (wash) |
| 14 | Crackear una captura (aircrack-ng o hashcat) |
| 15 | Pruebas de estrés/resiliencia (mdk4) |
| 16 | Gestionar capturas (listar / borrar / renombrar) |
| 17 | Estado de dependencias del sistema |
| 18 | Test de inyección de la interfaz (aireplay-ng --test) |
| 0 | Salir (ofrece desactivar el modo monitor) |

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
  wps.py                 Escaneo y ataques WPS (reaver / bully)
  wep.py                 Suite WEP guiada (ARP, chopchop, frag, clientless)
  eviltwin.py            Evil Twin / rogue AP + portal cautivo por plantillas
  enterprise.py          Auditoría WPA-Enterprise (hostapd-wpe, EAP)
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
