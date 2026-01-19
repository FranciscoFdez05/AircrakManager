#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import subprocess
import time
import platform
import sys
from pathlib import Path

# Importaciones modulos
from utilitis.activeDisable import *
from utilitis.showNetworks import showNetworks, exploreNetworks
from utilitis.showClients import showClients  
from config.logEvent import logEvent

def clearScreen():
    os.system("cls" if os.name == "nt" else "clear")

def check_sudo():
    # Comprueba si el script tiene privilegios de root, si no, los solicita.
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
    # Pedir sudo al inicio
    check_sudo()
    
    if not osCheck():
        sys.exit(1)

    target_nw = None # Variable para guardar la red seleccionada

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
╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝ ╚══════╝╚═╝  ╚═╝       
       github page : https://github.com/FranciscoFdez05 \033[0m
        """)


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
        
        print("0. Exit")
        print("1. Activar modo monitor")
        print("2. Desactivar modo monitor (Managed)")
        print("3. Mostrar redes (Visual)")
        print("-------------")
        print("4. Explorar redes (Seleccionar objetivo)")
        print("5. Ver usuarios de la red")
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
                print("\033[91m[!] El modo monitor esta desactivado.\033[0m")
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
                    input("\nObjetivo fijado correctamente. Presiona ENTER...")
            else:
                print("\033[91m[!] Activa el modo monitor primero.\033[0m")
                time.sleep(2)

        elif option == "5":
            if not target_nw:
                print("\033[91m[!] Primero debes seleccionar una red (Opción 4).\033[0m")
                time.sleep(2)
            elif not isMonitorActive():
                print("\033[91m[!] El modo monitor debe estar activado.\033[0m")
                time.sleep(2)
            else:
                logEvent(f"Viendo usuarios de la red {target_nw['essid']}")
                showClients(target_nw) # <-- Llamada al nuevo módulo

        else:
            print("Opción no válida.")
            time.sleep(1)









if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupción del usuario. Saliendo...")
        sys.exit(0)