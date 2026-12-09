#!/usr/bin/env python3
# -*- coding: utf-8 -*-

__version__ = "1.0.0"

import os
import time
import platform
import sys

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
    announce('Tip: opcion 22 abre el menu de plugins (defensivo).', level='INFO', say=False)

    while True:
        clearScreen()
        print("""\033[91m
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
       github page : https://github.com/FranciscoFdez05 \033[0m
        """)
        print(f"\033[90m       v{__version__}\033[0m")


        # 1. Mostrar la tarjeta de red (interfaz) seleccionada
        iface_actual = loadMonitorIface()
        iface_display = f"\033[93m{iface_actual}\033[0m" if iface_actual else "\033[90mDesconocida\033[0m"
        print(f"Tarjeta de red seleccionada: {iface_display}")

        # 2. Mostrar si el modo monitor está activado
        modoMonitor = isMonitorActive()
        status_str = "\033[92mactivado\033[0m" if modoMonitor else "\033[91mdesactivado\033[0m"
        print(f"El modo monitor esta {status_str}")
        
        # 3. Mostrar red seleccionada si existe (del punto 4)
        red_display = f"\033[94m{target_nw['essid']}\033[0m [\033[93m{target_nw['bssid']}\033[0m]" if target_nw else "\033[90mNinguna\033[0m"
        print(f"Red seleccionada: {red_display}\n")
        
        print("00. Exit")
        print("01. Activar modo monitor")
        print("02. Desactivar modo monitor (Managed)")
        print("03. Mostrar redes (Visual)")
        print("-------------")
        print("04. Explorar redes (Seleccionar objetivo)")
        print("05. Ver usuarios de la red")
        print("28. Mapa de reconocimiento (redes + clientes, grafico interactivo)")
        print("\033[90m--- ATAQUES A LA RED (requieren objetivo) ---\033[0m")
        print("06. Capturar handshake WPA/WPA2 (deauth + captura)")
        print("07. Ataque PMKID (sin clientes)")
        print("08. Deautenticación masiva (broadcast)")
        print("09. Ataque WPS (Pixie-Dust / bruteforce)")
        print("10. Ataque WEP (fake auth + ARP replay)")
        print("11. Evil Twin / AP falso (portal cautivo o NAT)")
        print("25. Auditoria Enterprise (WPA-Enterprise / EAP)")
        print("27. Auditoria WPA3 (SAE / robustez)")
        print("\033[90m--- ATAQUE A CLIENTE ---\033[0m")
        print("12. Deautenticar cliente específico")
        print("\033[90m--- RECONOCIMIENTO / CRACKING ---\033[0m")
        print("13. Escanear redes con WPS (wash)")
        print("14. Crackear captura (aircrack-ng / hashcat)")
        print("\033[90m--- UTILIDADES ---\033[0m")
        print("15. Pruebas de estres (mdk4)")
        print("16. Gestionar capturas")
        print("17. Estado de dependencias")
        print("18. Test de inyección de la interfaz")
        print("19. Diagnostico / precheck del entorno")
        print("20. Analizar captura y generar informe")
        print("21. Recomendaciones de hardening del objetivo")
        print("29. Buscar actualizaciones / actualizar")
        print("\033[90m--- ATAQUE A LA LAN (MITM, requiere modo managed) ---\033[0m")
        print("24. ARP spoofing / MITM en la red local")
        print("\033[95m--- ATAQUES AUTOMATIZADOS (cadenas completas) ---\033[0m")
        print("26. Ataques automatizados (handshake, PMKID, Evil Twin, MITM)")
        # Contador de ataques en segundo plano (deauth continuo, etc.).
        try:
            activeJobs = activeJobsCount()
        except Exception:
            activeJobs = 0
        jobsLabel = f" \033[92m({activeJobs} activo{'s' if activeJobs != 1 else ''})\033[0m" if activeJobs else ""
        print(f"23. Ver / detener ataques activos{jobsLabel}")
        print("-------------")

        option = input("\n--> ").strip()
        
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
            if requireTarget(target_nw):
                captureHandshake(target_nw)

        elif option == "7":
            if requireTarget(target_nw):
                capturePMKID(target_nw)

        elif option == "8":
            if requireTarget(target_nw):
                deauthNetwork(target_nw)

        elif option == "9":
            if requireTarget(target_nw):
                attackWPS(target_nw)

        elif option == "10":
            if requireTarget(target_nw):
                attackWEP(target_nw)

        elif option == "11":
            if requireTarget(target_nw):
                evilTwin(target_nw)

        elif option == "25":
            if target_nw:
                enterpriseAttack(target_nw)
            else:
                announce("Primero selecciona un objetivo (Opcion 4).", level="WARN")
                time.sleep(2)

        elif option == "27":
            if target_nw:
                wpa3Audit(target_nw)
            else:
                announce("Primero selecciona un objetivo (Opcion 4).", level="WARN")
                time.sleep(2)

        elif option == "12":
            if requireTarget(target_nw):
                deauthClient(target_nw)

        elif option == "13":
            if isMonitorActive():
                scanWPS()
            else:
                announce("Activa el modo monitor primero.", level="WARN")
                time.sleep(2)

        elif option == "28":
            if isMonitorActive():
                logEvent("Generando mapa de reconocimiento (redes + clientes)")
                reconMap()
                input("\nPresiona ENTER para continuar...")
            else:
                announce("Activa el modo monitor primero.", level="WARN")
                time.sleep(2)

        elif option == "14":
            crackCapture()
            input("\nPresiona ENTER para continuar...")

        elif option == "15":
            stressMenu(target_nw)

        elif option == "16":
            manageCaptures()

        elif option == "17":
            showDependencyPanel()
            input("\nPresiona ENTER para continuar...")

        elif option == "18":
            iface = loadMonitorIface()
            if iface:
                testInjection(iface)
                input("\nPresiona ENTER para continuar...")
            else:
                announce("Activa el modo monitor primero.", level="WARN")
                time.sleep(2)
        elif option == "19":
            runPrecheck(interactive=True)
            input("\nPresiona ENTER para continuar...")

        elif option == "20":
            auditCapturesMenu()
            input("\nPresiona ENTER para continuar...")

        elif option == "21":
            if target_nw:
                recommendForNetwork(target_nw)
            else:
                announce("Primero selecciona un objetivo (Opcion 4).", level="WARN")
            input("\nPresiona ENTER para continuar...")

        elif option == '22':
            ctx = {
                'target': target_nw,
                'monitor_iface': loadMonitorIface(),
                'captures_dir': str(capturesPath()),
            }
            pluginsMenu(context=ctx)
            input('\nPresiona ENTER para continuar...')

        elif option == "23":
            jobsMenu()

        elif option == "24":
            arpSpoofMenu()

        elif option == "26":
            autoAttacksMenu(target_nw)

        elif option == "29":
            updateMenu(__version__)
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


