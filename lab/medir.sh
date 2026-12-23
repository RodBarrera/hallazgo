#!/usr/bin/env bash
# Escanea cada objetivo del laboratorio y muestra un resumen por proyecto y por CWE.
# Uso: bash <repositorio de hallazgo>/lab/medir.sh [--no-osv]      (desde ~/hallazgo-lab/trabajo)
set -euo pipefail

LAB_DIR="${LAB_DIR:-$HOME/hallazgo-lab}"
SRC_DIR="$LAB_DIR/objetivos"
OUT_DIR="$LAB_DIR/resultados/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT_DIR"
EXTRA=("$@")

printf "%-20s %10s %10s %12s %8s\n" "Objetivo" "Candidatos" "Conf.alta" "Deps c/CVE" "Seg."
printf "%-20s %10s %10s %12s %8s\n" "--------" "----------" "---------" "----------" "----"
for dir in "$SRC_DIR"/*/; do
  name="$(basename "$dir")"
  start=$(date +%s)
  hallazgo scan "$dir" --json --sarif "$OUT_DIR/$name.sarif" "${EXTRA[@]}" > "$OUT_DIR/$name.json" 2>/dev/null || true
  secs=$(( $(date +%s) - start ))
  new=$(jq '[.findings[] | select(.known_vulnerability|not)] | length' "$OUT_DIR/$name.json" 2>/dev/null || echo "?")
  high=$(jq '[.findings[] | select((.known_vulnerability|not) and .confidence=="alta")] | length' "$OUT_DIR/$name.json" 2>/dev/null || echo "?")
  deps=$(jq '[.findings[] | select(.known_vulnerability)] | length' "$OUT_DIR/$name.json" 2>/dev/null || echo "?")
  printf "%-20s %10s %10s %12s %8s\n" "$name" "$new" "$high" "$deps" "$secs"
done

echo
echo "Candidatos por CWE (todos los objetivos):"
jq -r '.findings[] | select(.known_vulnerability|not) | .cwe[]?' "$OUT_DIR"/*.json 2>/dev/null \
  | sort | uniq -c | sort -rn | head -20

echo
echo "Resultados JSON y SARIF en: $OUT_DIR"
echo "Para medir precisión: revisa cada candidato con 'hallazgo triage' y anota aciertos y falsos positivos en lab/metricas.md"
