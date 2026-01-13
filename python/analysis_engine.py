"""
analysis_engine.py

Syfte:
- Sammanställa säkerhetsdata från Bash och PowerShell
- Identifiera enkla anomalier och risker
- Generera en samlad säkerhetsrapport

Indata:
- data/linux_output.json
- data/windows_output.csv
- data/anomalies.log

Utdata:
- data/final_security_report.txt
"""

import json
import csv
from pathlib import Path


# ======================================
# Sökvägar (anpassade till din struktur)
# ======================================
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"

LINUX_JSON = DATA_DIR / "linux_output.json"
WINDOWS_CSV = DATA_DIR / "windows_output.csv"
ANOMALY_LOG = DATA_DIR / "anomalies.log"
REPORT_FILE = DATA_DIR / "final_security_report.txt"


# ======================================
# Inläsning
# ======================================
def load_linux_data():
    """
    Läser Linux-data från JSON.
    Returnerar:
    - lista med processer
    - lista med riskträffar eller felmeddelande
    """
    if not LINUX_JSON.exists():
        return [], ["Linux JSON saknas"]

    try:
        with open(LINUX_JSON, encoding="utf-8") as f:
            data = json.load(f)

        processes = data.get("processes", [])
        risks = data.get("risk_matches", [])

        return processes, risks

    except json.JSONDecodeError as e:
        # Viktigt: robust felhantering
        return [], [f"JSON-fel i linux_output.json: {e}"]


def load_windows_services():
    """
    Läser Windows-tjänster från CSV.
    """
    services = []

    if not WINDOWS_CSV.exists():
        return services

    with open(WINDOWS_CSV, encoding="utf-8") as f:
        reader = csv.DictReader(f)
        services.extend(reader)

    return services


def load_anomalies():
    """
    Läser anomaly-logg och hanterar UTF-16/NUL-tecken från Windows PowerShell.
    """
    if not ANOMALY_LOG.exists():
        return []

    try:
        # Försök läsa som UTF-16 (PowerShell-standard)
        with open(ANOMALY_LOG, encoding="utf-16") as f:
            lines = f.readlines()
    except UnicodeError:
        # Fallback till tolerant UTF-8
        with open(ANOMALY_LOG, encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()

    cleaned = []
    for line in lines:
        # Ta bort NUL-tecken och whitespace
        line = line.replace("\x00", "").strip()
        if line:
            cleaned.append(line)

    return cleaned

# ======================================
# Analys
# ======================================
def analyze(linux_risks, windows_services, anomalies):
    """
    Utför enkel säkerhetsanalys:
    - Linux riskprocesser
    - Riskabla Windows-tjänster
    - Loggade anomalier
    """
    report = []

    report.append("=== CENTRAL SÄKERHETSANALYS ===")
    report.append("")

    # -------- Linux --------
    report.append("Linux – Riskprocesser:")
    if linux_risks:
        for r in linux_risks:
            report.append(f"  - {r}")
    else:
        report.append("  - Inga riskprocesser identifierades.")
    report.append("")

    # -------- Windows --------
    risky_services = {"Telnet", "RemoteRegistry", "Spooler"}
    found = False

    report.append("Windows – Riskabla tjänster (Running):")
    for svc in windows_services:
        if svc.get("Name") in risky_services and svc.get("Status") == "Running":
            report.append(f"  - {svc['Name']}")
            found = True

    if not found:
        report.append("  - Inga riskabla tjänster aktiva.")
    report.append("")

    # -------- Loggar --------
    report.append("Anomalier från loggar:")
    if anomalies:
        for a in anomalies:
            report.append(f"  - {a}")
    else:
        report.append("  - Inga anomalier loggade.")
    report.append("")

    report.append("=== SLUT PÅ RAPPORT ===")

    return report


# ======================================
# Rapport
# ======================================
def write_report(lines):
    """
    Skriver slutrapport till fil.
    """
    with open(REPORT_FILE, "w", encoding="utf-8") as f:
        for line in lines:
            f.write(line + "\n")


# ======================================
# Main
# ======================================
def main():
    linux_processes, linux_risks = load_linux_data()
    windows_services = load_windows_services()
    anomalies = load_anomalies()

    report = analyze(linux_risks, windows_services, anomalies)
    write_report(report)

    print(f"[OK] Säkerhetsrapport skapad: {REPORT_FILE}")


if __name__ == "__main__":
    main()
