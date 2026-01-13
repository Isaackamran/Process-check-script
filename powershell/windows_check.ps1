# ============================================
# windows_check.ps1
# Syfte: Lista Windows-tjänster, identifiera
#        riskabla tjänster och logga avvikelser
# ============================================

$Output  = "../data/windows_output.csv"
$LogFile = "../data/anomalies.log"

# --- Loggfunktion ---
function Write-Log {
    param (
        [string]$Message
    )
    "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') - $Message" |
        Out-File -Append -FilePath $LogFile
}

# --- Hämta alla Windows-tjänster ---
function Get-Services {
    Get-Service | Select-Object Name, Status
}

# --- Kontrollera riskabla tjänster ---
function Test-RiskServices {
    param (
        $Services
    )

    $RiskyServices = @("Telnet", "RemoteRegistry", "Spooler")

    foreach ($svc in $Services) {
        if ($RiskyServices -contains $svc.Name -and $svc.Status -eq "Running") {
            Write-Log "VARNING: Riskabel tjänst aktiv - $($svc.Name)"
        }
    }
}


# =========================
# Huvudflöde
# =========================

# Säkerställ att data-katalogen finns
if (!(Test-Path "../data")) {
    New-Item -ItemType Directory "../data" | Out-Null
}

Write-Log "Startar Windows Security Scanner"

# Hämta tjänster
$Services = Get-Services

# Exportera till CSV
$Services | Export-Csv -NoTypeInformation -Path $Output

# Kontrollera risker
Test-RiskServices -Services $Services

Write-Log "Windows Security Scanner klar"
