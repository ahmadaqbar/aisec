#!/bin/bash
# Siapkan salinan kerja di runs/<waktu>/ (kode + model terlatih) dan cetak lokasinya. Dipakai untuk demo/uji live
# agar results/ historis tidak tersentuh.   Pakai: cd "$(bash lab/new_run.sh)" && source lab/env.sh
set -e; cd "$(dirname "$0")/.."
RUN="$PWD/runs/$(date +%Y%m%d-%H%M%S)"; mkdir -p "$RUN/results/capture"
cp -r src lab tests models requirements.txt "$RUN/"; echo "$RUN"
