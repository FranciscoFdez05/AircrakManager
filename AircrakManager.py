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
    # Devuelve True si 'iw dev' muestra alguna interfaz type monitor
    result = subprocess.run(["iw", "dev"], capture_output=True, text=True)
    return any(line.strip().startswith("type") and "monitor" in line for line in result.stdout.splitlines())


def startMonitor():
    # Lista interfaces Wi-Fi (managed) con iwconfig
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

    selectedIface = interfaces[int(choice) - 1]
    print(f"Activando modo monitor en {selectedIface} ...")
    subprocess.run(["sudo", "airmon-ng", "start", selectedIface], check=False)

    # Intentar detectar la interfaz monitor
    # Estrategia: reintentos leyendo 'iw dev' y buscando type monitor
    def listMonitorIfaces():
        r = subprocess.run(["iw", "dev"], capture_output=True, text=True)
        mons = []
        cur = None
        for ln in r.stdout.splitlines():
            ln = ln.strip()
            if ln.startswith("Interface"):
                cur = ln.split()[1]
            elif ln.startswith("type") and "monitor" in ln and cur:
                mons.append(cur)
        return mons

    maxAttempts = 6
    monIface = None
    for _ in range(maxAttempts):
        time.sleep(0.8)
        monitors = listMonitorIfaces()
        # Preferimos la convención "<iface>mon" si existe
        if f"{selectedIface}mon" in monitors:
            monIface = f"{selectedIface}mon"
            break
        # Si no, tomamos la primera monitor nueva que aparezca
        if monitors:
            # En muchos casos solo habrá una
            monIface = monitors[0]
            break

    if monIface:
        print(f"Modo monitor activo ({monIface})")
    else:
        print("No se pudo verificar que el modo monitor esté activo. Revisa permisos/driver/airmon-ng.")

    return monIface


def stopMonitor():
    # Enumerar interfaces monitor sin getMonitorIfaces()
    def listMonitorIfaces():
        r = subprocess.run(["iw", "dev"], capture_output=True, text=True)
        mons = []
        cur = None
        for ln in r.stdout.splitlines():
            ln = ln.strip()
            if ln.startswith("Interface"):
                cur = ln.split()[1]
            elif ln.startswith("type") and "monitor" in ln and cur:
                mons.append(cur)
        return mons

    monitors = listMonitorIfaces()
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
