#!/usr/bin/env python3
import subprocess
import os
import csv
import time
from pathlib import Path

# Configuraciones
temp_clients = "/tmp/clients_scan"
terminalCandidates = ["x-terminal-emulator", "mate-terminal", "gnome-terminal", "xfce4-terminal"]

def get_terminal():
    import shutil
    return next((t for t in terminalCandidates if shutil.which(t)), None)

def showClients(target):
    """Escanea y muestra solo los clientes conectados al objetivo seleccionado."""
    if not target:
        print("\033[91m[!] Error: No se ha seleccionado ninguna red.\033[0m")
        return

    # Limpiar temporales anteriores
    for f in Path("/tmp").glob("clients_scan*"):
        try: os.remove(f)
        except: pass

    from utilitis.showNetworks import loadMonitorIface
    iface = loadMonitorIface()
    terminal = get_terminal()

    # Comando para escanear solo el objetivo específico
    bssid = target['bssid']
    channel = target['ch']
    cmd = f"airodump-ng --bssid {bssid} --channel {channel} --write {temp_clients} --output-format csv {iface}"

    print(f"\n\033[93m[*] Escaneando clientes en {target['essid']} ({bssid})...\033[0m")
    
    try:
        fullCmd = [terminal, "-e", "bash", "-c", cmd]
        scan_proc = subprocess.Popen(fullCmd, start_new_session=True)

        print("\033[92m[>] Espera unos segundos a que aparezcan clientes en la nueva ventana.")
        input("[>] Presiona ENTER AQUÍ para ver la lista de clientes capturados...\033[0m")
        
        # Detener el escaneo
        subprocess.run(["sudo", "pkill", "-f", "airodump-ng"], stderr=subprocess.DEVNULL)
        time.sleep(1)

    except Exception as e:
        print(f"Error: {e}")
        return

    # Procesar el archivo CSV para extraer clientes (Stations)
    clients = []
    csv_file = f"{temp_clients}-01.csv"
    
    if not os.path.exists(csv_file):
        print("\033[91m[!] No se capturaron datos de clientes.\033[0m")
        return

    try:
        with open(csv_file, 'r', errors='ignore') as f:
            content = f.read()
            if "Station MAC" in content:
                station_part = content.split("Station MAC")[1]
                reader = csv.reader(station_part.splitlines())
                for row in reader:
                    if len(row) >= 6 and row[0].strip() != "":
                        clients.append({
                            'mac': row[0].strip(),
                            'pwr': row[3].strip(),
                            'packets': row[4].strip()
                        })
    except Exception as e:
        print(f"Error procesando clientes: {e}")

    if not clients:
        print("\033[93m[!] No se detectaron clientes activos en esta red.\033[0m")
    else:
        print(f"\n\033[95mCLIENTES DETECTADOS EN: {target['essid']}\033[0m")
        print(f"{'N.':<4} {'MAC CLIENTE':<20} {'PWR':<6} {'PAQUETES'}")
        print("-" * 50)
        for i, client in enumerate(clients, 1):
            print(f"{i:<4} {client['mac']:<20} {client['pwr']:<6} {client['packets']}")
    
    input("\nPresiona ENTER para volver...")