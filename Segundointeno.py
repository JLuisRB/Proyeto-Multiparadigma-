# -*- coding: utf-8 -*-
import wmi
import csv
import socket
import os

def auditar_equipo_local():
    print("="*60)
    print("AUDITORÍA LOCAL DE EQUIPO - SOPORTE TÉCNICO UMAD")
    print("="*60)
    print("[*] Extrayendo información de este equipo...\n")

    # Obtener el nombre de la computadora en la red
    hostname = socket.gethostname()
    try:
        ip_local = socket.gethostbyname(hostname)
    except:
        ip_local = "Desconocida"

    resultado = {
        "Hostname": hostname,
        "IP": ip_local,
        "Serial": "N/A",
        "Modelo": "N/A",
        "OS": "N/A",
        "CPU": "N/A",
        "RAM_GB": "N/A",
        "Motherboard": "N/A",
        "Estado": "Fallo"
    }

    try:
        # Al no poner credenciales ni IP, WMI escanea la máquina actual automáticamente
        # y usa los permisos de administrador con los que abriste el programa.
        conexion = wmi.WMI()

        for bios in conexion.Win32_BIOS(): resultado["Serial"] = bios.SerialNumber.strip()
        for sis in conexion.Win32_ComputerSystem(): resultado["Modelo"] = sis.Model.strip()
        for os_info in conexion.Win32_OperatingSystem(): resultado["OS"] = f"{os_info.Caption} (Build {os_info.BuildNumber})"
        for cpu in conexion.Win32_Processor(): resultado["CPU"] = cpu.Name.strip()
        for board in conexion.Win32_BaseBoard(): resultado["Motherboard"] = f"{board.Manufacturer} - {board.Product}"
        
        ram_bytes = sum(int(modulo.Capacity) for modulo in conexion.Win32_PhysicalMemory())
        resultado["RAM_GB"] = f"{round(ram_bytes / (1024**3))} GB"
            
        resultado["Estado"] = "Exito"
        
        # Mostrar en pantalla para que el becario vea que funcionó
        print(f"  [+] Equipo: {hostname}")
        print(f"  [+] Modelo: {resultado['Modelo']}")
        print(f"  [+] Serial: {resultado['Serial']}")
        print(f"  [+] RAM:    {resultado['RAM_GB']}")
        print(f"  [+] OS:     {resultado['OS']}")
        
    except Exception as e:
        print(f"  [-] Error al extraer datos: {e}")

    # ==========================================
    # GUARDADO EN CSV (Modo 'Append')
    # ==========================================
    archivo_salida = "Inventario_UMAD.csv"
    
    # Verifica si el archivo ya existe en la USB
    archivo_existe = os.path.isfile(archivo_salida)

    try:
        # La 'a' significa Append (Añadir al final). No borra lo anterior.
        with open(archivo_salida, "a", newline="", encoding="utf-8") as f:
            campos = ["Hostname", "IP", "Modelo", "Serial", "OS", "CPU", "RAM_GB", "Motherboard", "Estado"]
            escritor = csv.DictWriter(f, fieldnames=campos)
            
            # Si el archivo es nuevo, le pone los encabezados arriba
            if not archivo_existe:
                escritor.writeheader()
                
            # Agrega la fila de esta computadora
            escritor.writerow(resultado)
            
        print(f"\n[✓] Datos guardados y añadidos a: {archivo_salida}")
    except PermissionError:
        print(f"\n[!] ERROR: Cierra el archivo {archivo_salida} si lo tienes abierto en Excel.")
    except Exception as e:
        print(f"\n[!] Error al guardar: {e}")

    print("="*60)
    input("Presiona ENTER para cerrar y pasar a la siguiente computadora...")

if __name__ == "__main__":
    auditar_equipo_local()