# -*- coding: utf-8 -*-
import wmi
import csv
import socket
import os
import subprocess
import winreg
import hashlib  

# ==========================================
# 1. EXTRACCIÓN DE SOFTWARE COMPLETO
# ==========================================
def obtener_software_instalado():
    software_list = []
    rutas_registro = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
    ]
    
    for hkey, ruta in rutas_registro:
        try:
            clave_base = winreg.OpenKey(hkey, ruta)
            for i in range(0, winreg.QueryInfoKey(clave_base)[0]):
                try:
                    subclave_nombre = winreg.EnumKey(clave_base, i)
                    subclave = winreg.OpenKey(clave_base, subclave_nombre)
                    nombre, _ = winreg.QueryValueEx(subclave, "DisplayName")
                    try:
                        version, _ = winreg.QueryValueEx(subclave, "DisplayVersion")
                    except FileNotFoundError:
                        version = "Desconocida"
                        
                    if nombre:
                        nombre_limpio = str(nombre).strip().replace(";", "")
                        version_limpia = str(version).strip()
                        software_list.append(f"{nombre_limpio} (v.{version_limpia})")
                except Exception:
                    continue
        except Exception:
            continue
            
    software_unico = sorted(list(set(software_list)))
    return " | ".join(software_unico)

# ==========================================
# 2. EXTRACCIÓN DE PUERTOS
# ==========================================
def obtener_puertos_abiertos():
    try:
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        salida = subprocess.check_output("netstat -ano", shell=True, text=True, startupinfo=startupinfo)
        puertos = set()
        for linea in salida.splitlines():
            if "LISTENING" in linea and "TCP" in linea:
                puerto = linea.split()[1].split(':')[-1]
                if puerto.isdigit():
                    puertos.add(int(puerto))
        return ", ".join(map(str, sorted(list(puertos))))
    except Exception:
        return "Error al leer puertos"

# ==========================================
# 3. RUTINA PRINCIPAL DE AUDITORÍA LOCAL
# ==========================================
def auditar_equipo_local():
    print("="*80)
    print("   AUDITORÍA LOCAL PROFUNDA (Con Hardware Fingerprint) - UMAD")
    print("="*80)
    print("[*] Extrayendo Hardware, Red, Puertos, Software y generando Hash...\n")

    hostname = socket.gethostname()

    resultado = {
        "Device_Hash": "N/A",  # <--- NUEVO CAMPO
        "Hostname": hostname,
        "IPv4": "N/A",
        "IPv6": "N/A",
        "MAC_Address": "N/A",
        "Modelo": "N/A",
        "Serial": "N/A",
        "OS": "N/A",
        "CPU": "N/A",
        "RAM_GB": "N/A",
        "Motherboard": "N/A",
        "Puertos_Abiertos": obtener_puertos_abiertos(),
        "Software_Instalado": obtener_software_instalado(),
        "Estado": "Fallo"
    }

    try:
        conexion = wmi.WMI()

        # Extraer hardware base y SO
        for bios in conexion.Win32_BIOS(): resultado["Serial"] = bios.SerialNumber.strip()
        for sis in conexion.Win32_ComputerSystem(): resultado["Modelo"] = sis.Model.strip()
        for os_info in conexion.Win32_OperatingSystem(): resultado["OS"] = f"{os_info.Caption} (Build {os_info.BuildNumber})"
        for cpu in conexion.Win32_Processor(): resultado["CPU"] = cpu.Name.strip()
        for board in conexion.Win32_BaseBoard(): resultado["Motherboard"] = f"{board.Manufacturer} - {board.Product}"
        
        ram_bytes = sum(int(modulo.Capacity) for modulo in conexion.Win32_PhysicalMemory())
        resultado["RAM_GB"] = f"{round(ram_bytes / (1024**3))} GB"
        
        # Extraer información de Red (IPs y MAC)
        for nic in conexion.Win32_NetworkAdapterConfiguration(IPEnabled=True):
            if nic.IPAddress:
                for ip in nic.IPAddress:
                    if '.' in ip and resultado["IPv4"] == "N/A": 
                        resultado["IPv4"] = ip
                    if ':' in ip and resultado["IPv6"] == "N/A": 
                        resultado["IPv6"] = ip
            if nic.MACAddress:
                resultado["MAC_Address"] = nic.MACAddress
            break  
            
        resultado["Estado"] = "Exito"
        
        # ==========================================
        # GENERACIÓN DEL HASH DEL DISPOSITIVO
        # Mezclamos Serial, MAC y Motherboard para crear la huella digital
        # ==========================================
        texto_para_hash = f"{resultado['Serial']}_{resultado['MAC_Address']}_{resultado['Motherboard']}"
        hash_sha256 = hashlib.sha256(texto_para_hash.encode('utf-8')).hexdigest()
        resultado["Device_Hash"] = hash_sha256

        # Impresión en pantalla
        print(f"  [+] Fingerprint: {resultado['Device_Hash']}") # Imprime el hash completo
        print(f"  [+] Equipo:      {hostname}")
        print(f"  [+] Hardware:    {resultado['Modelo']} | RAM: {resultado['RAM_GB']}")
        print(f"  [+] Red:         {resultado['IPv4']} | MAC: {resultado['MAC_Address']}")
        
        cantidad_software = len(resultado['Software_Instalado'].split(' | ')) if resultado['Software_Instalado'] else 0
        print(f"  [+] Software:    Se detectaron {cantidad_software} programas instalados.")
        print(f"  [+] Puertos TCP: {resultado['Puertos_Abiertos']}")
        
    except Exception as e:
        print(f"  [-] Error al extraer datos: {e}")

    # ==========================================
    # 4. GUARDADO EN CSV
    # ==========================================
    archivo_salida = "Inventario_UMAD.csv"
    archivo_existe = os.path.isfile(archivo_salida)

    try:
        with open(archivo_salida, "a", newline="", encoding="utf-8") as f:
            # Agregamos Device_Hash al principio de las columnas
            campos = ["Device_Hash", "Hostname", "IPv4", "IPv6", "MAC_Address", "Modelo", "Serial", "OS", "CPU", "RAM_GB", "Motherboard", "Puertos_Abiertos", "Software_Instalado", "Estado"]
            escritor = csv.DictWriter(f, fieldnames=campos)
            
            if not archivo_existe:
                escritor.writeheader()
                
            escritor.writerow(resultado)
            
        print(f"\n[✓] ¡Éxito! Datos y Hash guardados en la USB: {archivo_salida}")
    except PermissionError:
        print(f"\n[!] ERROR: Cierra el archivo {archivo_salida} si lo tienes abierto en Excel.")
    except Exception as e:
        print(f"\n[!] Error al guardar: {e}")

    print("="*80)
    input("Presiona ENTER para cerrar y pasar a la siguiente computadora...")

if __name__ == "__main__":
    auditar_equipo_local()