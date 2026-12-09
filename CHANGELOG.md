# Changelog

Todos los cambios relevantes de este proyecto se documentan en este archivo.

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/)
y el versionado se adhiere a [SemVer](https://semver.org/lang/es/).

## [No publicado]

## [1.0.0] - 2026-12-09

Primera versión estable y etiquetada. Consolida el gestor interactivo de
auditoría WiFi con sus flujos manuales, los flujos automatizados y las
auditorías de WPA3 y WPA-Enterprise.

### Añadido

- Menú interactivo por consola sobre `aircrack-ng`, `iw` e `ip`: activar y
  desactivar el modo monitor (con randomización opcional de la MAC), explorar
  redes y listar los clientes asociados.
- Captura de handshake WPA/WPA2 (airodump + deauth), ataque PMKID sin clientes
  (`hcxdumptool`) y deautenticación masiva o dirigida.
- Ataques WPS (Pixie-Dust y bruteforce con `reaver`/`bully`) y escaneo de redes
  con WPS activo (`wash`).
- Suite WEP guiada: ARP replay, chopchop, fragmentation, caffe-latte y hirte.
- Evil Twin / AP falso con portal cautivo por plantillas o modo NAT.
- Auditoría WPA-Enterprise / EAP con RADIUS falso (`hostapd-wpe`, `asleap`).
- Auditoría de robustez WPA3 / SAE (opción 27): clasificación del modo,
  resistencia a deauth con veredicto PMF por `tshark`, downgrade de modo
  transición, captura del intercambio SAE, DoS de commits SAE e información de
  Dragonblood.
- Ataques automatizados (opción 26): cadenas completas de handshake + crack,
  PMKID + crack, Evil Twin y MITM ARP.
- Mapa de reconocimiento (opción 28): grafo force-directed interactivo en HTML
  autocontenido (sin CDN) que asocia cada red con sus clientes. Ofrece un modo
  avanzado que, tras el escaneo, revela las redes con ESSID oculto
  deautenticando a sus clientes para forzar la reasociación (`hiddenSsid`);
  de paso guarda el `.cap`, que puede contener el handshake WPA/WPA2. Técnica
  disruptiva, solo con autorización expresa.
- Resolución del fabricante por OUI de la MAC a partir del fichero del IEEE o de
  `aircrack-ng`, con detección de MAC aleatorias (localmente administradas).
- Cracking de capturas por CPU (`aircrack-ng`) o GPU (`hashcat`, formato 22000).
- ARP spoofing / MITM en modo managed, pruebas de estrés con `mdk4`, gestor de
  capturas, panel de estado de dependencias, test de inyección, diagnóstico del
  entorno, generación de informe de auditoría y recomendaciones de hardening.
- Suite de tests con `pytest` sobre las partes deterministas: validadores,
  puntuación y clasificación de seguridad, parseo de CSV de `airodump-ng`,
  resolución de fabricante por OUI, grafo y escapado HTML del mapa de
  reconocimiento, revelado de SSID oculto y generación del `hostapd.conf` de la
  auditoría WPA3.
- Comprobación de versión y actualización (opción 29): compara la versión local
  (SemVer) con la última release o tag publicado en GitHub y, si el clon es un
  repositorio git, ofrece actualizar con `git pull --ff-only` tras verificar que
  no haya cambios locales sin guardar. Usa solo la biblioteca estándar.

### Cambiado

- Menú principal reorganizado en dos columnas alineadas (teniendo en cuenta el
  ancho real de los textos con color ANSI), conservando los números de cada
  opción para no romper la memoria muscular.

### Corregido

- El grafo del mapa de reconocimiento ahora ocupa toda la ventana del navegador
  (`100vw`/`100vh`) en lugar de quedar colapsado en algunos navegadores.

### Seguridad

- Los valores procedentes del escaneo (BSSID, canal, MAC de cliente) y el nombre
  de la interfaz se validan antes de interpolarse en comandos ejecutados como
  root; las rutas se escapan con `shlex.quote`.
- El ESSID se escapa al generar el informe HTML del mapa de reconocimiento para
  evitar inyección de HTML o ruptura del `<script>`.

[No publicado]: https://github.com/FranciscoFdez05/AircrakManager/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/FranciscoFdez05/AircrakManager/releases/tag/v1.0.0
