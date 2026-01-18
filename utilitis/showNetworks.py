#!/usr/bin/env python3
import subprocess
import shutil
import os
import csv
import time
from pathlib import Path
from collections import Counter

BASE_DIR = Path(__file__).resolve().parent.parent
stateFile = BASE_DIR / "config" / "monitorIface.txt"
temp_output = "/tmp/scan_result"
terminalCandidates = ["x-terminal-emulator", "mate-terminal", "gnome-terminal", "xfce4-terminal"]

def loadMonitorIface():
    return stateFile.read_text().strip() if stateFile.exists() else None

def get_terminal():
    return next((t for t in terminalCandidates if shutil.which(t)), None)

def showNetworks():
    iface = loadMonitorIface()
    if not iface: return
    terminal = get_terminal()
    cmd = f"airodump-ng {iface}"
    try:
        fullCmd = [terminal, "-e", "bash", "-c", f"{cmd}; exec bash"]
        subprocess.Popen(fullCmd, start_new_session=True)
    except Exception as e:
        print(f"Error: {e}")

def exploreNetworks():
    iface = loadMonitorIface()
    if not iface: return None

    for f in Path("/tmp").glob("scan_result*"):
        try: os.remove(f)
        except: pass

    terminal = get_terminal()
    output_base = "/tmp/scan_result"
    cmd_str = f"airodump-ng --write {output_base} --output-format csv {iface}"
    
    print(f"\n\033[93m[*] Lanzando escaneo en {iface}...\033[0m")
    
    try:
        fullCmd = [terminal, "-e", "bash", "-c", cmd_str]
        scan_proc = subprocess.Popen(fullCmd, start_new_session=True)

        print("\033[92m[>] Espera a que la nueva ventana muestre redes.")
        input("[>] Presiona ENTER AQUÍ cuando veas tu objetivo para listar...\033[0m")
        
        subprocess.run(["sudo", "pkill", "-f", "airodump-ng"], stderr=subprocess.DEVNULL)
        time.sleep(1.5) 
    except Exception as e:
        print(f"Error: {e}")
        return None

    networks = []
    clients_count = Counter() # Usamos Counter para contar usuarios por BSSID
    csv_file = f"{output_base}-01.csv"
    
    if not os.path.exists(csv_file):
        print("\033[91m[!] Error: No se generaron datos.\033[0m")
        return None

    try:
        with open(csv_file, 'r', errors='ignore') as f:
            content = f.read()
            parts = content.split("Station MAC")
            
            # 1. Procesar Access Points
            ap_section = parts[0].splitlines()
            reader_ap = csv.reader(ap_section)
            start_ap = False
            for row in reader_ap:
                if not row or len(row) < 14: continue
                if "BSSID" in row[0]: start_ap = True; continue
                if start_ap:
                    networks.append({
                        'bssid': row[0].strip(),
                        'ch': row[3].strip(),
                        'pwr': row[8].strip(),
                        'essid': row[13].strip() or "(Red Oculta)"
                    })

            # 2. Procesar Clientes y contar usuarios por red
            if len(parts) > 1:
                client_section = parts[1].splitlines()
                reader_cl = csv.reader(client_section)
                for row in reader_cl:
                    if len(row) > 5:
                        target_bssid = row[5].strip()
                        if target_bssid and target_bssid != "(not associated)":
                            clients_count[target_bssid] += 1
                            
    except Exception as e:
        print(f"Error procesando CSV: {e}")

    if not networks:
        print("No se encontraron redes.")
        return None

    # Mostrar tabla con indicador de clientes (*) y número de usuarios
    print(f"\n{'N.':<4} {'BSSID':<20} {'CH':<4} {'PWR':<5} {'USERS':<6} {'ESSID'}")
    print("-" * 80)
    for i, net in enumerate(networks, 1):
        num_users = clients_count[net['bssid']]
        has_clients = "*" if num_users > 0 else " "
        
        pwr_val = int(net['pwr']) if net['pwr'].replace('-','').isdigit() else 0
        color = "\033[92m" if pwr_val > -65 else "\033[0m"
        
        # Imprimimos la fila incluyendo la columna USERS
        print(f"{i:<2}{has_clients}  {net['bssid']:<20} {net['ch']:<4} {net['pwr']:<5} {num_users:<6} {color}{net['essid']}\033[0m")

    print(f"\n\033[93m(*) Red con clientes conectados\033[0m")
    
    selection = input("\nSelecciona el número del objetivo: ")
    if selection.isdigit() and 0 < int(selection) <= len(networks):
        return networks[int(selection) - 1]
    return None