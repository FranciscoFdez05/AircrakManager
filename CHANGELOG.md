# Changelog

Todos los cambios relevantes de este proyecto se documentan en este archivo.

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/)
y el versionado se adhiere a [SemVer](https://semver.org/lang/es/).

## [1.1.0] - 2026-12-30

### Cambiado

- La captura de handshake (opción 8) valida mejor el resultado. Prueba primero
  con `cowpatty`, después busca con `tshark` una pareja de mensajes EAPOL que
  sirva para crackear y, por último, recurre a `aircrack-ng`; al terminar indica
  qué herramienta ha dado el veredicto. Antes solo se miraba `aircrack-ng`.
  `cowpatty` y `tshark` son opcionales: si faltan, se usa lo que haya instalado.
- Al explorar redes (opción 4) se pregunta qué banda escanear: 2.4 GHz, 5 GHz o
  ambas. Antes solo se escaneaba 2.4 GHz, que sigue siendo lo que se usa al
  pulsar ENTER. El listado incluye una columna con la banda de cada red.
- Se aceptan como objetivo canales hasta el 233, la numeración de 6 GHz
  (WiFi 6E). Antes el límite era el 196. El escaneo no recorre la banda de 6 GHz.
- El registro `config/monitorLog.txt` rota al superar 1 MB y conserva 3 copias.
  Antes crecía sin límite.
- El panel de dependencias incluye `cowpatty` y `gpspipe`, ambos opcionales.

### Añadido

- Wardriving (opción 30): escanea las redes del entorno y las exporta a
  `captures/wardriving_*.wigle.csv`, en el formato de wigle.net. Con un GPS
  conectado a través de `gpsd`, cada red lleva las coordenadas del lugar donde se
  vio por primera vez; sin GPS, las coordenadas quedan en blanco.
- Recolección de probe requests (opción 31): escucha, sin transmitir, qué redes
  buscan los dispositivos cercanos y las agrupa por red y por cliente. Guarda el
  resultado en `captures/probes.csv` y `captures/probes.json`.
- Resumen de la sesión (opción 32): el objetivo elegido, las capturas de
  handshake y PMKID, el wardriving y la recolección de probes quedan anotados
  con su hora en `captures/session_*.json`.
- Plugin «Rogue AP / Evil Twin detector» (opción 29): avisa cuando un mismo
  nombre de red aparece con varios BSSID, y señala si además cambian el
  fabricante o el cifrado. Si hay un objetivo seleccionado, su BSSID se toma como
  el legítimo. Solo observa, no ataca.
- Plugin «Deauth flood detector» (opción 29): escucha con `tshark` y avisa de
  ráfagas de tramas de deautenticación, indicando qué dirección las emite. Solo
  observa, no ataca.
- Los crackeos con hashcat (opción 18) se lanzan con un nombre de sesión y, si se
  interrumpen, se pueden retomar con la nueva entrada «Reanudar sesion hashcat».
- Menú en inglés al arrancar con `AIRCRACK_LANG=en`. La traducción es parcial: lo
  que aún no está traducido aparece en español.
- README en inglés y documentación técnica completa en español y en inglés.

## [1.0.1] - 2026-12-24

Versión de mantenimiento: correcciones de robustez y endurecimiento de la
construcción de comandos. No hay funciones nuevas ni cambios incompatibles.

### Corregido

- El menú principal ahora acepta las opciones escritas con el cero a la
  izquierda tal y como se muestran en pantalla: `07` selecciona lo mismo que
  `7`. Antes solo funcionaba la forma sin ceros y `07` no hacía nada.
- La lectura de la interfaz en modo monitor (`config/monitorIface.txt`) ya no
  interrumpe el programa si el fichero no se puede leer: ante un error devuelve
  «sin interfaz» en lugar de propagar la excepción. El fichero de estado se lee
  y escribe siempre en UTF-8.
- La detección del handshake tras la captura (opción 8) reconoce ahora cualquier
  recuento mayor que cero y los distintos formatos con que `aircrack-ng` lo
  informa (`1 handshake`, `(2 handshakes)`, columnas sin paréntesis). Antes solo
  se buscaba el texto fijo `1 handshake`, así que una captura con varios
  handshakes podía darse por no válida.

### Seguridad

- Las rutas de los ficheros de captura y de las configuraciones generadas
  (`dnsmasq`, `hostapd`, portal cautivo del Evil Twin, captura WPA3/SAE y
  downgrade) se escapan con `shlex.quote` antes de pasarlas a `airodump-ng`,
  `hcxdumptool`, `hostapd` y `dnsmasq`. Antes se interpolaban sin escapar o
  entre comillas simples puestas a mano, lo que permitía inyección de comandos
  si la ruta de trabajo contenía caracteres especiales.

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

[1.1.0]: https://github.com/FranciscoFdez05/AircrakManager/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/FranciscoFdez05/AircrakManager/releases/tag/v1.0.1
