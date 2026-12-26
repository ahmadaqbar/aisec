#!/bin/bash
# Jalankan sebagai root di VM Linux khusus lab (Ubuntu 24.04). Jangan di mesin produksi.
# Seluruh eksperimen berjalan pada salinan di runs/<waktu>/ sehingga results/ dan models/
# (bukti historis yang dirujuk paper) tidak pernah tertimpa.
set -e; cd "$(dirname "$0")"
RUN="$(bash lab/new_run.sh)"; cd "$RUN"; echo "Keluaran: $RUN"
bash lab/setup.sh
nohup ip netns exec victim python3 lab/victim_web.py >/tmp/web.log 2>&1 & sleep 2
for r in "capA 1" "capB 2" "capC 3" "capT2 6"; do python3 lab/capture.py $r; done
PYTHONPATH=src python3 src/train.py
PYTHONPATH=src python3 src/adversarial.py
source lab/env.sh    # setelah aplikasi web korban start, agar rahasia tidak ikut di environment-nya
PYTHONPATH=lab python3 lab/live.py
python3 lab/analyze_live.py
ip netns exec victim python3 tests/test_hitl.py | tee results/hitl_test.txt
