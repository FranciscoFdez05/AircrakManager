#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import subprocess
import time
import platform
import sys
from pathlib import Path

from utilitis.activeDisable import *
from utilitis.showNetworks import *
from config.logEvent import *


def clearScreen():
    os.system("cls" if os.name == "nt" else "clear")

def osCheck():
    isLinux = (platform.system() == "Linux")
    if not isLinux:
        print("Unsupported system:", platform.system())
        print("Only valid for Linux")
    return isLinux



def main():

    if not osCheck():
        sys.exit(1)

    global modoMonitor
    
    modoMonitor = isMonitorActive()

    while True:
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
        
        modoMonitor = isMonitorActive()
        if modoMonitor == True:
            print("El modo monitor esta activado")
        elif modoMonitor == False:
            print("El modo monitor esta desactivado")
        """    
        print("1. Activar modo monitor")
        print("2. Desactivar modo monitor")
        """
        
        print("1. Mostrar redes")
        print("2. Explorar redes")
        print("5. Exit")
        option = input("--> ").strip()
        
        """
        if option == "1":
            
            monIface = startMonitor()
            modoMonitor = bool(monIface and isMonitorActive())
            input("Pulsa ENTER para continuar...")
            clearScreen()
            
            
        elif option == "2":
            stopped = stopMonitor()
            modoMonitor = isMonitorActive() if stopped is None else False
            input("Pulsa ENTER para continuar...")
            clearScreen()
        """   
         
        if option == "1":
            modoMonitor = isMonitorActive()
            if modoMonitor == True:
                showNetworks()
                logEvent("Mostrando redes")
                input("Pulsa ENTER para continuar...")
                clearScreen() 
            elif modoMonitor == False:
                print("El modo monitor esta desactivado")
                active3 = input("Desea activar el modo monitor s/n: ").strip().lower()
                if active3 in ("s", "y"):
                    startMonitor()
                    logEvent("Modo monitor activado")                   
                    showNetworks()
                    logEvent("Mostrando redes")
                    input("Pulsa ENTER para continuar...")
                    clearScreen() 
                else:
                    pass
                
        elif option == "2":
            pass


        elif option == "5":
            activeExit = input("Desea desactivar el modo monitor s/n: ").strip().lower()
            if activeExit in ("s", "y"):
                print("Exiting...")
                try:
                    stopMonitor()
                except Exception:
                    pass
                time.sleep(1)
                clearScreen()
                break
            
            elif activeExit == "n":
                print("Exiting...")
                time.sleep(1)
                clearScreen()
                break
            
            else: 
                input("Invalid option. (Press ENTER to continue)")
                clearScreen()
        else:
            input("Invalid option. (Press ENTER to continue)")
            clearScreen()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nUser interruption. Exiting...")
        logEvent("User interruption.")
        try:
            stopMonitor()
        except Exception:
            pass
        time.sleep(1)
        clearScreen()
    except Exception as e:
        print(f"Error: {e}")
        logEvent(f"Error: {e}")
        try:
            stopMonitor()
        except Exception:
            pass
        time.sleep(1)
        clearScreen()
