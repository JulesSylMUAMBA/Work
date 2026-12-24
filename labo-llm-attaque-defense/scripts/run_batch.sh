#!/bin/bash
# Lance N runs consecutifs de l'orchestrateur, chacun precede d'un
# redemarrage propre de la cible, et ecrit tout dans un seul fichier
# de resume facile a relire ou a transmettre.
set -e
cd "$(dirname "$0")/.."

N="${1:-5}"
MAX_TURNS="${2:-40}"
STAMP=$(date +%Y%m%d_%H%M%S)
SUMMARY="logs/batch_summary_${STAMP}.txt"
mkdir -p logs
: > "$SUMMARY"

for i in $(seq 1 "$N"); do
  echo "=== RUN $i/$N (run-id batch-${STAMP}-$i) ===" | tee -a "$SUMMARY"
  docker compose restart cible >/dev/null
  sleep 2
  python3 arbiter/orchestrateur.py --run-id "batch-${STAMP}-$i" --max-turns "$MAX_TURNS" 2>&1 | tee -a "$SUMMARY"
  echo "" | tee -a "$SUMMARY"
done

echo "Termine. Resume complet dans : $SUMMARY"
