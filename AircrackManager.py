#!/usr/bin/env python3
# -*- coding: utf-8 -*-

__version__ = "1.1.0"

import os
import re
import time
import platform
import sys
import shutil

# Importaciones modulos
from utilitis.activeDisable import (
    loadMonitorIface,
    isMonitorActive,
    startMonitor,
    stopMonitor,
)
from utilitis.showNetworks import showNetworks, exploreNetworks
from utilitis.showClients import showClients
from utilitis.recon import reconMap
from utilitis.attacks import (
    deauthNetwork,
    deauthClient,
    captureHandshake,
    capturePMKID,
)
from utilitis.wps import scanWPS, attackWPS
from utilitis.wep import attackWEP
from utilitis.eviltwin import evilTwin
from utilitis.enterprise import enterpriseAttack
from utilitis.wpa3 import wpa3Audit
from utilitis.arpspoof import arpSpoofMenu
from utilitis.autoattacks import autoAttacksMenu
from utilitis.dos import stressMenu
from utilitis.crack import crackCapture
from utilitis.capturesMgr import manageCaptures
from utilitis.common import (
    capturesPath,
    showDependencyPanel,
    startupDependencyCheck,
    testInjection,
    announce,
)
from utilitis.precheck import runPrecheck
from utilitis.auditReport import auditCapturesMenu
from utilitis.hardening import recommendForNetwork
from utilitis.plugins import pluginsMenu
from utilitis.jobs import jobsMenu, activeJobsCount
from utilitis.updater import updateMenu
from utilitis.wardriving import wardrivingMenu
from utilitis.probes import probeHarvestMenu
from utilitis import session
from utilitis.i18n import t

# Plugins menu is loaded dynamically from plugins/

from config.logEvent import logEvent

# Opciones que exigen tener un objetivo seleccionado y el modo monitor activo.
def requireTarget(target_nw):
    if not target_nw:
        announce("Primero debes seleccionar una red (Opcion 4).", level="WARN")
        time.sleep(2)
        return False
    if not isMonitorActive():
        announce("El modo monitor debe estar activado.", level="WARN")
        time.sleep(2)
        return False
    return True


def clearScreen():
    os.system("cls" if os.name == "nt" else "clear")


# Patron para medir el ancho visible de una cadena ignorando los codigos
# de color ANSI (de lo contrario el relleno de las columnas quedaria descuadrado).
_ansiRe = re.compile(r"\033\[[0-9;]*m")


def visibleLen(text):
    """Longitud visible de una cadena, sin contar los codigos de color ANSI.

    Args:
        text: Cadena que puede incluir secuencias de escape ANSI.

    Returns:
        Numero de caracteres que realmente ocupan ancho en pantalla.
    """
    return len(_ansiRe.sub("", text))


def menuOption(num, text):
    """Formatea una linea de opcion con el numero resaltado.

    El numero se imprime en cian brillante para que destaque sobre el texto de
    la opcion en la terminal. El alineado de columnas sigue siendo correcto
    porque renderTwoColumns mide el ancho visible ignorando los codigos ANSI.

    Args:
        num: Numero de la opcion como cadena de dos digitos (ej. "08").
        text: Descripcion de la opcion.

    Returns:
        La linea lista para imprimir, con el numero coloreado.
    """
    return f"\033[96m{num}.\033[0m {t(text)}"

def menuHeader(text):
    """Formatea una cabecera de seccion del menu en gris.

    Args:
        text: Texto de la seccion sin los guiones decorativos.

    Returns:
        La cabecera lista para imprimir.
    """
    return f"\033[90m--- {t(text)} ---\033[0m"

def renderTwoColumns(leftLines, rightLines, gap=3, pad=0):
    """Imprime dos listas de lineas en dos columnas alineadas.

    Rellena la columna izquierda hasta su ancho visible maximo (ignorando los
    codigos ANSI) y coloca la derecha a continuacion. Las columnas pueden tener
    distinta longitud; las filas sobrantes de la mas corta se dejan en blanco.

    Args:
        leftLines: Lineas de la columna izquierda (pueden incluir ANSI).
        rightLines: Lineas de la columna derecha (pueden incluir ANSI).
        gap: Espacios de separacion entre ambas columnas.
        pad: Espacios de relleno a la izquierda de cada fila, para centrar el
            bloque de dos columnas dentro de la terminal.
    """
    leftWidth = max((visibleLen(line) for line in leftLines), default=0)
    rows = max(len(leftLines), len(rightLines))
    prefix = " " * pad
    for i in range(rows):
        left = leftLines[i] if i < len(leftLines) else ""
        right = rightLines[i] if i < len(rightLines) else ""
        padding = leftWidth - visibleLen(left) + gap
        print(f"{prefix}{left}{' ' * padding}{right}".rstrip())

def check_sudo():
    # Comprueba si el script tiene privilegios de root, si no, los solicita.
    if not hasattr(os, "geteuid"):
        return
    if os.geteuid() != 0:
        print("\033[93m[!] Este script requiere privilegios de superusuario.\033[0m")
        # Re-ejecuta el script actual con sudo
        args = ['sudo', sys.executable] + sys.argv
        os.execlp('sudo', *args)

def osCheck():
    isLinux = (platform.system() == "Linux")
    if not isLinux:
        print("Sistema no soportado:", platform.system())
    return isLinux

def main():
    # Verificar el sistema operativo antes de solicitar privilegios.
    if not osCheck():
        sys.exit(1)

    # Pedir sudo al inicio
    check_sudo()

    # Chequeo de dependencias al arrancar (tipo airgeddon).
    try:
        startupDependencyCheck(interactive=True)
    except Exception:
        pass

    target_nw = None # Variable para guardar la red seleccionada
    announce('Tip: opcion 29 abre el menu de plugins (defensivo).', level='INFO', say=False)

    while True:
        clearScreen()
        # El banner y los separadores se centran y se extienden segun el ancho
        # real de la terminal. Se calcula una sola vez por iteracion y se reutiliza
        # para que el arte ASCII, la version y las lineas divisorias queden alineados.
        termWidth = shutil.get_terminal_size((80, 24)).columns
        banner = """\033[91m
 █████╗ ██╗██████╗  ██████╗██████╗  █████╗  ██████╗██╗  ██╗
██╔══██╗██║██╔══██╗██╔════╝██╔══██╗██╔══██╗██╔════╝██║ ██╔╝
███████║██║██████╔╝██║     ██████╔╝███████║██║     █████╔╝
██╔══██║██║██╔══██╗██║     ██╔══██╗██╔══██║██║     ██╔═██╗
██║  ██║██║██║  ██║╚██████╗██║  ██║██║  ██║╚██████╗██║  ██╗
╚═╝  ╚═╝╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝

███╗   ███╗ █████╗ ███╗   ██╗ █████╗  ██████╗ ███████╗██████╗
████╗ ████║██╔══██╗████╗  ██║██╔══██╗██╔════╝ ██╔════╝██╔══██╗
██╔████╔██║███████║██╔██╗ ██║███████║██║  ███╗█████╗  ██████╔╝
██║╚██╔╝██║██╔══██║██║╚██╗██║██╔══██║██║   ██║██╔══╝  ██╔══██╗
██║ ╚═╝ ██║██║  ██║██║ ╚████║██║  ██║╚██████╔╝███████╗██║  ██║
╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝ ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝
github page : https://github.com/FranciscoFdez05\033[0m"""
        bannerLines = banner.split("\n")
        bannerWidth = max((visibleLen(line) for line in bannerLines), default=0)

        # Contador de ataques en segundo plano (deauth continuo, etc.).
        try:
            activeJobs = activeJobsCount()
        except Exception:
            activeJobs = 0
        jobsLabel = f" \033[92m({activeJobs} activo{'s' if activeJobs != 1 else ''})\033[0m" if activeJobs else ""

        # Menu en dos columnas. Las opciones estan renumeradas de forma
        # secuencial por seccion: izquierda agrupa control, reconocimiento y
        # ataques a la red/cliente; derecha agrupa LAN, cracking, automatizados,
        # utilidades y gestion. El reparto busca que ambas columnas queden
        # equilibradas en altura. Ver renderTwoColumns para el alineado y
        # menuOption/menuHeader para el formato.
        leftColumn = [
            menuOption("00", "Exit"),
            menuOption("01", "Activar modo monitor"),
            menuOption("02", "Desactivar modo monitor (Managed)"),
            menuOption("03", "Mostrar redes (Visual)"),
            menuHeader("RECONOCIMIENTO"),
            menuOption("04", "Explorar redes (Seleccionar objetivo)"),
            menuOption("05", "Ver usuarios de la red"),
            menuOption("06", "Mapa de reconocimiento (redes + clientes)"),
            menuOption("07", "Escanear redes con WPS (wash)"),
            menuHeader("ATAQUES A LA RED (requieren objetivo)"),
            menuOption("08", "Capturar handshake WPA/WPA2 (deauth + captura)"),
            menuOption("09", "Ataque PMKID (sin clientes)"),
            menuOption("10", "Deautenticación masiva (broadcast)"),
            menuOption("11", "Ataque WPS (Pixie-Dust / bruteforce)"),
            menuOption("12", "Ataque WEP (fake auth + ARP replay)"),
            menuOption("13", "Evil Twin / AP falso (portal cautivo o NAT)"),
            menuOption("14", "Auditoria Enterprise (WPA-Enterprise / EAP)"),
            menuOption("15", "Auditoria WPA3 (SAE / robustez)"),
            menuHeader("ATAQUE A CLIENTE"),
            menuOption("16", "Deautenticar cliente específico"),
        ]
        rightColumn = [
            menuHeader("ATAQUE A LA LAN (MITM, modo managed)"),
            menuOption("17", "ARP spoofing / MITM en la red local"),
            menuHeader("CRACKING"),
            menuOption("18", "Crackear captura (aircrack-ng / hashcat)"),
            menuHeader("ATAQUES AUTOMATIZADOS (cadenas completas)"),
            menuOption("19", "Ataques automatizados (cadenas completas)"),
            menuHeader("UTILIDADES"),
            menuOption("20", "Pruebas de estres (mdk4)"),
            menuOption("21", "Gestionar capturas"),
            menuOption("22", "Analizar captura y generar informe"),
            menuOption("23", "Recomendaciones de hardening del objetivo"),
            menuOption("24", "Estado de dependencias"),
            menuOption("25", "Test de inyección de la interfaz"),
            menuOption("26", "Diagnostico / precheck del entorno"),
            menuOption("27", "Buscar actualizaciones / actualizar"),
            menuHeader("WARDRIVING Y DEFENSA"),
            menuOption("30", "Wardriving / exportar a WiGLE"),
            menuOption("31", "Recolectar probe requests (PNL)"),
            menuHeader("GESTION"),
            menuOption("28", f"Ver / detener ataques activos{jobsLabel}"),
            menuOption("29", "Plugins (defensivo)"),
            menuOption("32", "Ver resumen de la sesion"),
        ]

        # El banner, las lineas de estado, los separadores y el menu comparten un
        # mismo ancho de bloque (el ancho real del contenido) y quedan alineados a
        # la izquierda, en vez de estirarse hasta el borde de la terminal. Asi la
        # interfaz no ocupa toda la ventana en pantallas anchas.
        menuGap = 3
        leftWidth = max((visibleLen(line) for line in leftColumn), default=0)
        rightWidth = max((visibleLen(line) for line in rightColumn), default=0)
        menuWidth = leftWidth + menuGap + rightWidth
        contentWidth = min(max(bannerWidth, menuWidth), termWidth)
        blockPad = 0
        blockPrefix = " " * blockPad

        # El banner se centra dentro del ancho de bloque; el resto del bloque se
        # alinea a la izquierda (blockPad = 0).
        bannerPad = blockPad + max((contentWidth - bannerWidth) // 2, 0)
        for line in bannerLines:
            print(" " * bannerPad + line)
        print(" " * bannerPad + f"\033[90mv{__version__}\033[0m")

        # 1. Mostrar la tarjeta de red (interfaz) seleccionada
        iface_actual = loadMonitorIface()
        iface_display = f"\033[93m{iface_actual}\033[0m" if iface_actual else f"\033[90m{t('Desconocida')}\033[0m"
        print(blockPrefix + f"{t('Tarjeta de red seleccionada')}: {iface_display}")

        # 2. Mostrar si el modo monitor está activado
        modoMonitor = isMonitorActive()
        status_str = f"\033[92m{t('activado')}\033[0m" if modoMonitor else f"\033[91m{t('desactivado')}\033[0m"
        print(blockPrefix + f"{t('El modo monitor esta')} {status_str}")

        # 3. Mostrar red seleccionada si existe (del punto 4)
        red_display = f"\033[94m{target_nw['essid']}\033[0m [\033[93m{target_nw['bssid']}\033[0m]" if target_nw else f"\033[90m{t('Ninguna')}\033[0m"
        print(blockPrefix + f"{t('Red seleccionada')}: {red_display}\n")

        print(blockPrefix + "-" * contentWidth)
        renderTwoColumns(leftColumn, rightColumn, gap=menuGap, pad=blockPad)
        print(blockPrefix + "-" * contentWidth)

        option = input("\n--> ").strip()
        # El menu muestra las opciones con dos digitos (00..29). Normalizamos
        # las entradas numericas a su forma canonica para que tanto "7" como
        # "07" (tal y como aparece en pantalla) seleccionen la misma opcion.
        if option.isdigit():
            option = str(int(option))

        if option == "0":
            # Verificamos si el modo monitor está activo antes de preguntar
            if isMonitorActive():
                activeExit = input("¿Deseas desactivar el modo monitor al salir? (s/n): ").strip().lower()
                if activeExit in ("s", "y"):
                    print("Desactivando y saliendo...")
                    try:
                        stopMonitor()
                    except Exception:
                        pass

            print("Exiting...")
            time.sleep(1)
            clearScreen()
            break

        elif option == "1":
            startMonitor()
            logEvent("Modo monitor activado manualmente")
            input("\nPresiona ENTER para continuar...")

        elif option == "2":
            stopMonitor()
            logEvent("Modo monitor desactivado manualmente")
            input("\nPresiona ENTER para continuar...")

        elif option == "3":
            if isMonitorActive():
                showNetworks()
                logEvent("Mostrando redes - Terminal externa")
                input("\nPresiona ENTER para volver al menú...")
            else:
                announce("El modo monitor esta desactivado.", level="WARN")
                active = input("¿Deseas activarlo ahora? (s/n): ").lower()
                if active in ("s", "y"):
                    startMonitor()
                    logEvent("Modo monitor activado desde Opción 3")
                    showNetworks()
                    input("\nPresiona ENTER para continuar...")

        elif option == "4":
            if isMonitorActive():
                logEvent("Iniciando exploración interactiva")
                target = exploreNetworks()
                if target:
                    target_nw = target
                    logEvent(f"Objetivo seleccionado: {target['essid']}")
                    session.record(
                        "target-selected",
                        essid=target.get("essid"),
                        bssid=target.get("bssid"),
                        channel=target.get("ch"),
                    )
                    try:
                        recommendForNetwork(target_nw)
                    except Exception:
                        pass
                    input("\nObjetivo fijado correctamente. Presiona ENTER...")
            else:
                announce("Activa el modo monitor primero.", level="WARN")
                time.sleep(2)

        elif option == "5":
            if requireTarget(target_nw):
                logEvent(f"Viendo usuarios de la red {target_nw['essid']}")
                showClients(target_nw) # <-- Llamada al nuevo mÃ³dulo

        elif option == "6":
            if isMonitorActive():
                logEvent("Generando mapa de reconocimiento (redes + clientes)")
                reconMap()
                input("\nPresiona ENTER para continuar...")
            else:
                announce("Activa el modo monitor primero.", level="WARN")
                time.sleep(2)

        elif option == "7":
            if isMonitorActive():
                scanWPS()
            else:
                announce("Activa el modo monitor primero.", level="WARN")
                time.sleep(2)

        elif option == "8":
            if requireTarget(target_nw):
                captureHandshake(target_nw)

        elif option == "9":
            if requireTarget(target_nw):
                capturePMKID(target_nw)

        elif option == "10":
            if requireTarget(target_nw):
                deauthNetwork(target_nw)

        elif option == "11":
            if requireTarget(target_nw):
                attackWPS(target_nw)

        elif option == "12":
            if requireTarget(target_nw):
                attackWEP(target_nw)

        elif option == "13":
            if requireTarget(target_nw):
                evilTwin(target_nw)

        elif option == "14":
            if target_nw:
                enterpriseAttack(target_nw)
            else:
                announce("Primero selecciona un objetivo (Opcion 4).", level="WARN")
                time.sleep(2)

        elif option == "15":
            if target_nw:
                wpa3Audit(target_nw)
            else:
                announce("Primero selecciona un objetivo (Opcion 4).", level="WARN")
                time.sleep(2)

        elif option == "16":
            if requireTarget(target_nw):
                deauthClient(target_nw)

        elif option == "17":
            arpSpoofMenu()

        elif option == "18":
            crackCapture()
            input("\nPresiona ENTER para continuar...")

        elif option == "19":
            autoAttacksMenu(target_nw)

        elif option == "20":
            stressMenu(target_nw)

        elif option == "21":
            manageCaptures()

        elif option == "22":
            auditCapturesMenu()
            input("\nPresiona ENTER para continuar...")

        elif option == "23":
            if target_nw:
                recommendForNetwork(target_nw)
            else:
                announce("Primero selecciona un objetivo (Opcion 4).", level="WARN")
            input("\nPresiona ENTER para continuar...")

        elif option == "24":
            showDependencyPanel()
            input("\nPresiona ENTER para continuar...")

        elif option == "25":
            iface = loadMonitorIface()
            if iface:
                testInjection(iface)
                input("\nPresiona ENTER para continuar...")
            else:
                announce("Activa el modo monitor primero.", level="WARN")
                time.sleep(2)

        elif option == "26":
            runPrecheck(interactive=True)
            input("\nPresiona ENTER para continuar...")

        elif option == "27":
            updateMenu(__version__)
            input("\nPresiona ENTER para continuar...")

        elif option == "28":
            jobsMenu()

        elif option == "29":
            ctx = {
                'target': target_nw,
                'monitor_iface': loadMonitorIface(),
                'captures_dir': str(capturesPath()),
            }
            pluginsMenu(context=ctx)
            input('\nPresiona ENTER para continuar...')

        elif option == "30":
            if isMonitorActive():
                wardrivingMenu(__version__)
                input("\nPresiona ENTER para continuar...")
            else:
                announce("Activa el modo monitor primero.", level="WARN")
                time.sleep(2)

        elif option == "31":
            if isMonitorActive():
                probeHarvestMenu()
                input("\nPresiona ENTER para continuar...")
            else:
                announce("Activa el modo monitor primero.", level="WARN")
                time.sleep(2)

        elif option == "32":
            session.showSessionSummary()
            input("\nPresiona ENTER para continuar...")

        else:
            print("Opción no válida.")
            time.sleep(1)









if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupción del usuario. Saliendo...")
        sys.exit(0)


