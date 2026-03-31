import requests
import time
import ipaddress
import csv
from datetime import datetime

VT_API_KEY = 'API_KEY'
VT_URL = 'https://www.virustotal.com/api/v3/ip_addresses/'

def is_public_ip(ip_string):
    """Comprueba si una IP es pública (evita enviar IPs internas a VT)."""
    try:
        ip = ipaddress.ip_address(ip_string)
        return ip.is_global
    except ValueError:
        return False # No es una IP válida

def check_ip_reputation(ip):
    """Consulta la API de VirusTotal para una IP específica."""
    headers = {
        "accept": "application/json",
        "x-apikey": VT_API_KEY
    }
    
    try:
        response = requests.get(VT_URL + ip, headers=headers)
        if response.status_code == 200:
            data = response.json()
            stats = data['data']['attributes']['last_analysis_stats']
            return stats['malicious'], stats['suspicious']
        else:
            return None, None
    except Exception as e:
        return None, None

def main():
    print("--- 🛡️ Iniciando SOC L1 Triage Automator (Pro Version) ---\n")
    
    resultados = [] # Lista para guardar los datos del CSV
    
    try:
        with open('ips_sospechosas.txt', 'r') as file:
            ips = [line.strip() for line in file if line.strip()]
            
        for ip in ips:
            print(f"[*] Analizando IP: {ip} ...")
            
            if not is_public_ip(ip):
                print(f"   [-] SALTADA: {ip} es una IP Privada/Inválida. No se envía a VT por OpSec.")
                resultados.append([ip, "Privada/Invalida", "N/A", "N/A"])
                continue
                
            malicious, suspicious = check_ip_reputation(ip)
            
            if malicious is not None:
                if malicious > 0:
                    print(f"   [!] ALERTA: {malicious} motores la detectan como MALICIOSA.")
                    estado = "Maliciosa"
                elif suspicious > 0:
                    print(f"   [?] AVISO: {suspicious} motores la detectan como SOSPECHOSA.")
                    estado = "Sospechosa"
                else:
                    print(f"   [v] LIMPIA: 0 detecciones. Parece segura.")
                    estado = "Limpia"
                    
                resultados.append([ip, estado, malicious, suspicious])
            else:
                print(f"   [-] Error de API con esta IP.")
                resultados.append([ip, "Error API", "N/A", "N/A"])
            
            time.sleep(15) 
            
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        nombre_archivo = f"reporte_triaje_{timestamp}.csv"
        
        with open(nombre_archivo, mode='w', newline='') as file:
            writer = csv.writer(file)
            writer.writerow(["Direccion_IP", "Veredicto", "Detecciones_Maliciosas", "Detecciones_Sospechosas"])
            writer.writerows(resultados)
            
        print(f"\n[+] Analisis completado. Reporte guardado como: {nombre_archivo}")
            
    except FileNotFoundError:
        print("Error: No se encontro el archivo 'ips_sospechosas.txt'")

if __name__ == "__main__":
    main()