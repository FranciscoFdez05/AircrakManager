import os
import subprocess
import time
import platform
import sys

def clearScreen():
    os.system("cls" if os.name == "nt" else "clear")

def osCheck():
    isLinux = (platform.system() == "Linux")
    if not isLinux:
        print("Unsupported system:", platform.system())
        print("Only valid for Linux")
    return isLinux

def selectAntena():
    # Devuelve lista de interfaces Wi-Fi detectadas por iwconfig
    result = subprocess.run(["iwconfig"], capture_output=True, text=True)
    lines = result.stdout.splitlines()
    interfaces = []
    for line in lines:
        if "IEEE 802.11" in line:
            iface = line.split()[0]
            interfaces.append(iface)
    return interfaces

def getMonitorIfaces():
    # Devuelve lista de interfaces en modo monitor según 'iw dev'
    result = subprocess.run(["iw", "dev"], capture_output=True, text=True)
    lines = result.stdout.splitlines()
    monitors = []
    currentIface = None
    for line in lines:
        line = line.strip()
        if line.startswith("Interface"):
            currentIface = line.split()[1]
        elif line.startswith("type") and "monitor" in line and currentIface:
            monitors.append(currentIface)
    return monitors

def isMonitorActive():
    # True si hay al menos una interfaz en modo monitor
    return len(getMonitorIfaces()) > 0

def startMonitor():
    # Muestra interfaces Wi-Fi, elige una y la pone en modo monitor
    result = subprocess.run(["iwconfig"], capture_output=True, text=True)
    lines = result.stdout.splitlines()
    interfaces = [line.split()[0] for line in lines if "IEEE 802.11" in line]

    if not interfaces:
        print("No se detectan interfaces Wi-Fi.")
        return None

    print("Interfaces Wi-Fi disponibles:")
    for i, iface in enumerate(interfaces, 1):
        print(f"{i}) {iface}")

    choice = input("Elige interfaz (número): ").strip()
    if not choice.isdigit() or not (1 <= int(choice) <= len(interfaces)):
        print("Opción inválida.")
        return None

    iface = interfaces[int(choice) - 1]
    print(f"Activando modo monitor en {iface} ...")
    subprocess.run(["sudo", "airmon-ng", "start", iface], check=False)
    # Airmon-ng suele crear iface+mon, pero comprobamos de verdad:
    monitorsBefore = set(getMonitorIfaces())
    time.sleep(0.5)
    monitorsAfter = set(getMonitorIfaces())
    newMonitors = list(monitorsAfter - monitorsBefore)
    monIface = newMonitors[0] if newMonitors else (iface + "mon" if (iface + "mon") in monitorsAfter else None)

    if monIface:
        print(f"Modo monitor activo ({monIface})")
    else:
        print("No se pudo verificar que el modo monitor esté activo.")
    return monIface

def stopMonitor():
    # Muestra interfaces en modo monitor, elige una y la devuelve a modo normal
    monitors = getMonitorIfaces()

    if not monitors:
        print("No hay interfaces en modo monitor.")
        return None

    print("Interfaces en modo monitor:")
    for i, iface in enumerate(monitors, 1):
        print(f"{i}) {iface}")

    choice = input("Elige interfaz a desactivar (número): ").strip()
    if not choice.isdigit() or not (1 <= int(choice) <= len(monitors)):
        print("Opción inválida.")
        return None

    iface = monitors[int(choice) - 1]
    print(f"Desactivando {iface} ...")
    subprocess.run(["sudo", "airmon-ng", "stop", iface], check=False)
    subprocess.run(["sudo", "service", "NetworkManager", "restart"], check=False)
    print("Monitor desactivado.")
    return iface

def main():
    # Si quieres forzar solo Linux, descomenta este bloque
    # if not osCheck():
    #     sys.exit(1)

    global modoMonitor
    modoMonitor = isMonitorActive()

    while True:
        print("""\033[92m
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
            
        print("1. Activar modo monitor")
        print("2. Desactivar modo monitor")
        print("5. Exit")
        option = input("--> ").strip()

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
        elif option == "5":
            print("Exiting...")
            try:
                stopMonitor()
            except Exception:
                pass
            time.sleep(1)
            clearScreen()
            break
        else:
            input("Invalid option. (Press ENTER to continue)")
            clearScreen()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nUser interruption. Exiting...")
        try:
            stopMonitor()
        except Exception:
            pass
        time.sleep(1)
        clearScreen()
    except Exception as e:
        print(f"Error: {e}")
        try:
            stopMonitor()
        except Exception:
            pass
        time.sleep(1)
        clearScreen()
