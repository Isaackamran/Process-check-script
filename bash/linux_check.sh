#!/bin/bash
# ============================================
# linux_check.sh
# Syfte: Inventera processer i Git Bash,
#        jämföra mot risklista och logga fynd
# ============================================

OUTPUT="../data/linux_output.json"
LOGFILE="../data/anomalies.log"
RISKFILE="../data/risklist.txt"

mkdir -p ../data

log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') - $1" >> "$LOGFILE"
}

# --- Läs risklista ---
RISKS=()
if [ -f "$RISKFILE" ]; then
    while read -r r; do
        [ -n "$r" ] && RISKS+=("$r")
    done < "$RISKFILE"
fi

log "Startar Linux Security Scanner (Git Bash)"

# --- Samla processnamn ---
PROCESSES=$(ps -W | awk 'NR>1 {print $NF}' | sort -u)

# --- Riskkontroll ---
RISK_MATCHES=()
for p in $PROCESSES; do
    for r in "${RISKS[@]}"; do
        echo "$p" | grep -qi "$r" && RISK_MATCHES+=("$p")
    done
done

# --- JSON-export ---
{
    echo "{"
    echo "  \"processes\": ["
    first=1
    for p in $PROCESSES; do
        [ $first -eq 0 ] && echo ","
        first=0
        echo "    \"$p\""
    done
    echo ""
    echo "  ],"
    echo "  \"risk_matches\": ["
    first=1
    for r in "${RISK_MATCHES[@]}"; do
        [ $first -eq 0 ] && echo ","
        first=0
        echo "    \"$r\""
        log "VARNING: Riskprocess upptäckt - $r"
    done
    echo ""
    echo "  ]"
    echo "}"
} > "$OUTPUT"

log "Linux Security Scanner klar"
