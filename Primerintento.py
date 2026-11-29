import scapy.all as scapy
import wmi
import csv
import concurrent.futures
import time

# ==========================================
# CONFIGURACIÓN DEL SISTEMA
# ==========================================
# En la red de la UMAD, ajusta el rango al segmento que auditarán
RANGO_RED = "192.168.1.0/24" 

# Credenciales con permisos de Administrador en las PCs destino
# Si la PC que ejecuta el script ya es admin del dominio, puedes dejar esto en blanco o ajustarlo.
USUARIO_ADMIN = "DOMINIO\\Administrador"
PASSWORD_ADMIN = "TuPasswordSeguro"

# ==========================================
# FASE 1: LEVANTAMIENTO DE RED (ARP)
# ==========================================
def escanear_red_arp(ip_rango):
    print(f"[*] Iniciando levantamiento ARP en {ip_rango}...")
    arp_request = scapy.ARP(pdst=ip_rango)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_request_broadcast = broadcast/arp_request
    
    # timeout=2 espera 2 segundos máximo por respuesta
    respuestas = scapy.srp(arp_request_broadcast, timeout=2, verbose=False)[0]

    ips_vivas = []
    for elemento in respuestas:
        ips_vivas.append(elemento[1].psrc)
        
    print(f"[+] Se encontraron {len(ips_vivas)} dispositivos activos en la red.")
    return ips_vivas

# ==========================================
# FASE 2: AUDITORÍA DE HARDWARE Y OS (WMI)
# ==========================================
def auditar_pc(ip_objetivo):
    """
    Se conecta a una PC específica vía WMI y extrae sus datos vitales.
    """
    resultado = {
        "IP": ip_objetivo,
        "Serial": "N/A",
        "Modelo": "N/A",
        "Sistema Operativo": "N/A",
        "Estado": "Fallo de conexión / No es Windows"
    }
    
    try:
        # Conexión WMI remota
        conexion = wmi.WMI(computer=ip_objetivo, user=USUARIO_ADMIN, password=PASSWORD_ADMIN)
        
        # 1. Obtener Número de Serie (BIOS)
        for bios in conexion.Win32_BIOS():
            resultado["Serial"] = bios.SerialNumber.strip()
            
        # 2. Obtener Modelo (ComputerSystem)
        for sistema in conexion.Win32_ComputerSystem():
            resultado["Modelo"] = sistema.Model.strip()
            
        # 3. Obtener Sistema Operativo (Vital para cruzar con MITRE CVE)
        for os in conexion.Win32_OperatingSystem():
            resultado["Sistema Operativo"] = f"{os.Caption} (Build {os.BuildNumber})"
            
        resultado["Estado"] = "Auditado con éxito"
        print(f"  [+] Éxito en IP: {ip_objetivo} -> {resultado['Modelo']} | {resultado['Serial']}")
        
    except Exception:
        # Falla si es un celular, impresora, o el firewall de Windows bloquea WMI
        print(f"  [-] Omitiendo {ip_objetivo}: No administrable vía WMI.")
        
    return resultado

# ==========================================
# EJECUCIÓN PRINCIPAL CON HILOS (THREADING)
# ==========================================
def iniciar_brigada():
    tiempo_inicio = time.time()
    print("="*60)
    print("SISTEMA DE AUDITORÍA Y LEVANTAMIENTO DE RED - UMAD")
    print("="*60)
    
    # 1. Obtener IPs
    lista_ips = escanear_red_arp(RANGO_RED)
    
    if not lista_ips:
        print("[!] No se detectaron equipos. Revisa tu conexión o el rango de red.")
        return

    print("\n[*] Iniciando extracción de datos WMI (Multihilo)...")
    inventario_final = []

    # 2. Procesar IPs en paralelo (Threading) para máxima velocidad
    # max_workers=20 significa que interroga a 20 computadoras al mismo tiempo
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
        # Mapeamos la función auditar_pc a toda la lista de IPs
        resultados = executor.map(auditar_pc, lista_ips)
        
        for dato in resultados:
            inventario_final.append(dato)

    # 3. Exportar resultados a CSV
    archivo_salida = "Inventario_UMAD.csv"
    with open(archivo_salida, mode='w', newline='', encoding='utf-8') as archivo_csv:
        campos = ["IP", "Modelo", "Serial", "Sistema Operativo", "Estado"]
        escritor = csv.DictWriter(archivo_csv, fieldnames=campos)
        
        escritor.writeheader()
        escritor.writerows(inventario_final)

    tiempo_total = round(time.time() - tiempo_inicio, 2)
    print("\n" + "="*60)
    print(f"[✓] Brigada finalizada en {tiempo_total} segundos.")
    print(f"[✓] Reporte generado exitosamente: {archivo_salida}")
    print("="*60)

# Punto de entrada del script
if __name__ == "__main__":
    iniciar_brigada()