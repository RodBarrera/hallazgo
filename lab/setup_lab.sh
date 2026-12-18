#!/usr/bin/env bash
# Prepara el laboratorio de Hallazgo en Kali Linux.
# - Instala dependencias del sistema
# - Instala Hallazgo con pipx desde esta carpeta
# - Clona aplicaciones vulnerables a propósito (solo su código; no las ejecuta)
#
# Uso:  bash lab/setup_lab.sh            (desde la raíz del proyecto hallazgo)
set -euo pipefail

LAB_DIR="${LAB_DIR:-$HOME/hallazgo-lab}"
SRC_DIR="$LAB_DIR/objetivos"
WS_DIR="$LAB_DIR/trabajo"
PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

echo "==> Dependencias del sistema (pide tu contraseña de sudo)"
sudo apt-get update -qq
sudo apt-get install -y -qq git pipx python3-venv jq >/dev/null
pipx ensurepath >/dev/null || true
export PATH="$HOME/.local/bin:$PATH"

echo "==> Instalando Hallazgo con pipx"
pipx install --force "$PROJECT_DIR" >/dev/null
hallazgo version

echo "==> Clonando objetivos del laboratorio en $SRC_DIR"
mkdir -p "$SRC_DIR" "$WS_DIR"
clone() {  # clone <url> <carpeta>
  if [ -d "$SRC_DIR/$2/.git" ]; then
    git -C "$SRC_DIR/$2" pull -q --ff-only || true
  else
    git clone -q --depth 1 "$1" "$SRC_DIR/$2"
  fi
  echo "    $2  ($(git -C "$SRC_DIR/$2" rev-parse --short HEAD))"
}
clone https://github.com/digininja/DVWA.git              dvwa        # PHP
clone https://github.com/adeyosemanputra/pygoat.git      pygoat      # Python / Django
clone https://github.com/OWASP/NodeGoat.git              nodegoat    # Node.js / Express
clone https://github.com/juice-shop/juice-shop.git       juice-shop  # TypeScript / Express
cp -r "$PROJECT_DIR/tests/fixtures" "$SRC_DIR/fixtures-hallazgo"
echo "    fixtures-hallazgo (apps mínimas con fallas plantadas y casos seguros)"

echo "==> Espacio de trabajo en $WS_DIR"
cd "$WS_DIR"
[ -f hallazgo.toml ] || hallazgo init

cat <<EOF

Listo. Siguientes pasos:
  cd $WS_DIR
  bash $PROJECT_DIR/lab/medir.sh          # escanea todos los objetivos y resume
  hallazgo scan $SRC_DIR/dvwa             # o uno a la vez
  hallazgo triage

Estos proyectos son vulnerables a propósito: sus fallas ya son conocidas y NO se
reportan como CVE. Sirven para medir qué detecta Hallazgo y cuántos falsos positivos genera.
EOF
