# Auditoría Local Agentless y Gestión de Activos (CMDB) - UMAD

Herramienta portátil desarrollada en Python 3 para el levantamiento automatizado de inventario físico y lógico (Hardware, Red, Puertos TCP y Software) con generación de huella digital criptográfica (*Hardware Fingerprint*) bajo el marco de referencia de **ITIL 4**.

---

## 🎯 ¿Por qué hice este proyecto?

### Problema operativo
En los laboratorios de cómputo de la Universidad Madero (UMAD), el levantamiento de inventario de activos de TI se realizaba de manera manual o estática. Este proceso consumía decenas de horas-hombre del personal de Soporte Técnico, era propenso a errores de captura y generaba registros duplicados o desactualizados en la Base de Datos de Gestión de la Configuración (CMDB).

### Reto técnico
El objetivo inicial fue crear un escáner automatizado por red. Sin embargo, el entorno real presentó dos bloqueos críticos:
1. **Restricciones de seguridad perimetral:** Los firewalls institucionales y políticas de red bloqueaban las consultas WMI remotas y el tráfico de descubrimiento ARP masivo.
2. **Volatilidad de identificadores:** Identificar equipos mediante su dirección IP o *Hostname* resultaba ineficiente, ya que las IPs cambian por DHCP y los nombres de equipo se pierden tras un formateo.

**La solución:** Migrar hacia una arquitectura *agentless* (sin instalación de agentes ni dependencias) compilada en un ejecutable portátil (vía memoria USB) que extrae parámetros directamente de la BIOS y el Registro de Windows, generando un identificador único e inmutable (**Hash SHA-256**) por cada equipo físico.

---

## 🧩 Alineación con ITIL 4

Esta herramienta traduce las prácticas de gestión de servicios en datos reales para la toma de decisiones:

| Concepto ITIL 4 | Aplicación en el Proyecto |
| :--- | :--- |
| **Gestión de Activos de TI (ITAM)** | Extracción automatizada de CPU, RAM, Motherboard y modelo para planificar ciclos de vida y renovaciones. |
| **Gestión de la Configuración (CMDB)** | Cada equipo es un *Configuration Item (CI)* identificado de forma única mediante su **Hash SHA-256**, garantizando una "Única Fuente de Verdad". |
| **Gestión de la Seguridad de la Información** | Auditoría de puertos TCP en escucha (`LISTENING`) y versiones de software instalado para detectar vulnerabilidades y superficie de ataque. |
| **Principios Guía Aplicados** | *Enfoque en el valor* (ahorro operativo), *Empezar donde se está* (uso de WMI/Registro nativos sin costos extra) y *Mantenerlo sencillo y práctico* (ejecución portátil vía USB). |

---

## 🚀 Cómo ejecutarlo

No requiere instalar Python ni librerías adicionales en las computadoras a auditar. Todo está empaquetado en un único archivo ejecutable independiente (`.exe`).

### Requisitos
* **Sistema Operativo:** Windows 10 / 11 o Windows Server.
* **Permisos:** Ejecución como **Administrador** (recomendado para leer todas las claves del Registro y puertos activos).
* **Medio:** Memoria USB (para almacenar el ejecutable y consolidar el archivo de inventario).

### Pasos de ejecución
1. Descarga el archivo ejecutable (`escaner_umad_hash.exe`) desde la sección de **Releases** de este repositorio y guárdalo en una memoria USB.
2. Conecta la USB en el equipo del laboratorio que deseas auditar.
3. Haz clic derecho sobre `escaner_umad_hash.exe` y selecciona **Ejecutar como administrador**.
4. Espera de 3 a 5 segundos mientras la consola extrae los datos de hardware, red, puertos y software.
5. Al ver el mensaje `[✓] ¡Éxito! Datos y Hash guardados en la USB`, presiona `ENTER` para cerrar la ventana y pasar a la siguiente computadora.
6. Todos los registros se irán acumulando automáticamente en el archivo `Inventario_UMAD.csv` dentro de la misma carpeta de la USB.

---

## 📊 Datos recolectados (14 parámetros)

Cada ejecución genera una fila en `Inventario_UMAD.csv` con la siguiente estructura:
* **Identidad:** `Device_Hash` (SHA-256), `Hostname`, `Serial` (BIOS), `Modelo`.
* **Red:** `IPv4`, `IPv6`, `MAC_Address`.
* **Hardware y SO:** `OS` (con número de compilación/Build), `CPU`, `RAM_GB`, `Motherboard`.
* **Seguridad y Software:** `Puertos_Abiertos` (TCP en escucha), `Software_Instalado` (nombre y versión exacta), `Estado`.

---

## 🤖 Bitácora con IA (Decisiones clave de ingeniería)

Durante el desarrollo asistido por IA, se iteró sobre la arquitectura del sistema tomando cuatro decisiones técnicas fundamentales:

### 1. Descarte del escaneo remoto por red (`scapy` + WMI remoto)
* **Qué se pidió a la IA:** Generar un escáner multihilo (`ThreadPoolExecutor`) usando `scapy` para descubrir hosts activos por ARP en un segmento `/24` y extraer sus datos vía WMI remoto.
* **Qué se ajustó/descartó:** Se descartó por completo el enfoque de red (`RANGO_RED`, `escanear_red_arp()`, `auditar_pc()`) y se eliminaron las credenciales de administrador hardcodeadas (`USUARIO_ADMIN`, `PASSWORD_ADMIN`).
* **Por qué:** En pruebas reales, los firewalls de Windows bloqueaban las peticiones WMI entrantes y almacenar contraseñas de dominio en texto plano dentro del código representaba una vulnerabilidad crítica de seguridad. Se optó por ejecución local portable empaquetada en un `.exe`.

### 2. Sustitución de consulta WMI de software por lectura del Registro (`winreg`)
* **Qué se pidió a la IA:** Obtener la lista de todos los programas instalados en cada computadora para auditar licenciamiento y versiones vulnerables.
* **Qué se ajustó/descartó:** Se descartó el uso de la clase `Win32_Product` de WMI y se implementó lectura directa sobre el Registro de Windows (`winreg`) en las rutas `Uninstall` de `HKEY_LOCAL_MACHINE` (32 y 64 bits) y `HKEY_CURRENT_USER`.
* **Por qué:** Consultar `Win32_Product` en WMI es extremadamente lento y dispara reconfiguraciones internas de paquetes MSI en Windows. Leer el Registro redujo el tiempo de ejecución a menos de un segundo sin afectar el rendimiento del equipo.

### 3. Creación del *Hardware Fingerprint* con SHA-256
* **Qué se pidió a la IA:** Definir una llave primaria confiable para evitar registros duplicados en el archivo CSV consolidado.
* **Qué se ajustó/descartó:** Se descartó usar la dirección IP o el nombre del equipo como identificador y se implementó `hashlib.sha256()` concatenando el Número de Serie de la BIOS, la dirección MAC y el modelo de la tarjeta madre (`Motherboard`).
* **Por qué:** Garantiza la integridad de la CMDB. Aunque una computadora sea formateada o cambie de dirección IP, su firma criptográfica de hardware permanece idéntica.

### 4. Persistencia acumulativa (`mode='a'`) y manejo de bloqueos de Excel
* **Qué se pidió a la IA:** Exportar los resultados a un formato estándar compatible con herramientas de análisis de datos.
* **Qué se ajustó/descartó:** Se cambió el modo de apertura del CSV de escritura destructiva (`w`) a modo anexar (`a`) validando la existencia previa del archivo con `os.path.isfile()`, además de agregar captura específica para `PermissionError` y una pausa interactiva (`input()`).
* **Por qué:** Al auditar decenas de máquinas en un laboratorio usando la misma memoria USB, el modo `w` habría borrado los registros anteriores. El manejo de `PermissionError` evita que el programa colapse si el técnico deja abierto `Inventario_UMAD.csv` en Excel mientras audita otra máquina.
