import os
import subprocess
import time
import platform
import sys

def clearScreen():
    os.system("cls" if os.name == "nt" else "clear")

def osCheck():
    is_linux = (platform.system() == "Linux")
    if not is_linux:
        print("Unsupported system:", platform.system())
        print("Only valid for Linux")
    return is_linux
    
def selectAntena():
    subprocess.run(["sudo iwconfig"])

    
def main():
    # Corta de raíz si no es Linux
    if not osCheck():
        sys.exit(1)
        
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
╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝                                                                 
       github page : https://github.com/FARLOPITEC \033[0m             
        """)

        print("5. Exit")
        option = input("--> ").strip()

        if option == "1":
            pass
        elif option == "2":
            pass
        elif option == "3":
            pass
        elif option == "4":
            pass
        elif option == "5":
            pass
            print("Exiting...")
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
        time.sleep(1)
        clearScreen()
    except Exception as e:
        print(f"Error: {e}")
        time.sleep(1)
        clearScreen()
