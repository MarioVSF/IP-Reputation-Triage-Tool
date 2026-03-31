# SOC L1 Triage Automator (Python) 🛡️

Script de automatización para el triaje inicial de incidentes en un SOC Nivel 1. Optimiza el análisis de indicadores de compromiso (IoCs) masivos.

## 🚀 Características Principales
- **Análisis Multi-IP:** Procesa listados masivos desde archivos de texto.
- **Integración con VirusTotal v3:** Consulta reputación en tiempo real.
- **OpSec & Data Privacy:** Filtrado automático de direcciones IP privadas/internas (RFC 1918) para evitar fugas de información a APIs externas.
- **Reporting Automático:** Genera reportes en formato `.csv` con marca de tiempo para adjuntar como evidencia en sistemas de ticketing (Jira, ServiceNow).

## 🛠️ Requisitos
- Python 3.x
- Librería `requests` (`pip install requests`)
- API Key de VirusTotal

## 📖 Uso
1. Añadir las IPs sospechosas en `ips_sospechosas.txt`.
2. Configurar la API Key en el script.
3. Ejecutar: `python triage_automator.py`