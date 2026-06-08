#!/bin/bash
set -e

URL="https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-java-v1-3.zip"
ZIP="juliet.zip"
DEST="./data/raw"

echo "==> Vérification de unzip..."
if ! command -v unzip &> /dev/null; then
    echo "    unzip non trouvé, installation..."
    sudo apt-get install -y unzip
fi

echo "==> Téléchargement du dataset Juliet..."
wget -q --show-progress -O "$ZIP" "$URL"

echo "==> Extraction..."
unzip -q "$ZIP" -d juliet_tmp

echo "==> Déplacement de CWE89_SQL_Injection..."
mkdir -p "$DEST"
mv juliet_tmp/Java/src/testcases/CWE89_SQL_Injection "$DEST/"

echo "==> Nettoyage..."
rm -rf juliet_tmp "$ZIP"

echo "==> Done. Dataset disponible dans $DEST/CWE89_SQL_Injection"
