# AI Intrusion Detection & Response (Tugas 4 PJ065 Cyber Security)
Prototipe lima lapisan: Suricata -> fitur (Python) -> Random Forest ONNX + SHAP -> SIEM ringan (MITRE ATT&CK) -> SOAR (graduated response, whitelist, HITL, TTL).

**Peringatan:** berisi aplikasi yang sengaja rentan dan skrip serangan. Hanya untuk lab terisolasi milik sendiri; jangan dijalankan pada mesin produksi.

```
netns client / atk --> netns victim (web + SSH)
                            |
 L1 Suricata --> eve.json --> L2 collector.py + features.py
                                   |--> L3 inference.py :9000  (ONNX, SHAP)
                                   |--> L4 siem.py      :9001  (skor >= 0,6)
                                   '--> L5 soar.py      :9002 --> iptables
```

## Cara cepat: Docker
Butuh Docker dengan Compose. Container berjalan tanpa jaringan luar.

    docker compose build
    docker compose run --rm lab pytest    # tes otomatis, sekitar 1 menit
    docker compose run --rm lab           # seluruh eksperimen, sekitar 30 menit; keluaran di runs/

Container diberi `NET_ADMIN` dan `SYS_ADMIN` untuk membuat network namespace. Hak ini besar, jadi jalankan hanya pada mesin lab.

## Tanpa Docker (Ubuntu 24.04, root, Python 3.12+)
    sudo -i
    apt-get update
    apt-get install -y suricata nmap hydra hping3 openssh-server openssh-client sshpass iproute2 iptables \
      netcat-openbsd iputils-ping ethtool curl procps wkhtmltopdf python3-venv
    cd <repositori>
    python3 -m venv /opt/aisec-venv && . /opt/aisec-venv/bin/activate
    pip install -r requirements.lock
    ./run_all.sh
    bash lab/teardown.sh --hapus-user     # setelah selesai

`lab/setup.sh` membuat akun `labuser` dengan kata sandi yang tertulis di skrip **pada mesin host**. Gunakan VM sekali pakai dan jalankan pembersihan. Suricata dan sshd dari paket apt juga bisa aktif sebagai layanan host; lab tidak membutuhkannya.

## Keluaran dan bukti historis
- Setiap eksperimen ditulis ke `runs/<waktu>/` (tidak dilacak git).
- `results/` dan `models/` adalah bukti yang dirujuk paper dan tidak ditimpa. Periksa: `sha256sum -c HISTORICAL_SHA256SUMS`.
- `replications/` berisi ringkasan eksperimen ulang. Angkanya sedikit berbeda karena pewaktuan jaringan tidak deterministik.

## Demo dan uji live tanpa merekam ulang
Sebagai root, dengan virtualenv aktif:

    cd "$(bash lab/new_run.sh)"     # salinan kerja, memakai model terlatih
    bash lab/setup.sh
    ip netns exec victim python3 lab/victim_web.py &
    source lab/env.sh               # membuat/memuat .env (PSEUDO_KEY dan SOAR_TOKEN acak)
    PYTHONPATH=lab python3 lab/live.py    # sekitar 11 menit

Selama uji berjalan, dari terminal lain di folder yang sama (jalankan `source lab/env.sh` lebih dulu):

    ip netns exec victim curl localhost:9001/dashboard      # dasbor SIEM
    printf 'header = "Authorization: Bearer %s"\n' "$SOAR_TOKEN" | \
      ip netns exec victim curl -s -K - localhost:9002/tickets

Keputusan analis: `POST /tickets/{id}/approve` atau `/reject` dengan header yang sama. Token dikirim lewat stdin agar tidak tampak di daftar proses.

Status tiket: `pending` (menunggu analis), `auto_blocked` (diblokir otomatis), `released` (blokir otomatis berakhir), `approved`, dan `rejected`.

## Rahasia
Tidak ada kunci bawaan; `.env` tidak dilacak git. Bukti historis di `results/` dibuat dengan kunci lama yang sudah publik, sehingga pseudonimnya dapat dibalik; isinya hanya IP lab sintetis. Untuk menganalisis ulang data itu: `PSEUDO_KEY=ganti-kunci-lab`.

## Pengujian
    pip install -r requirements-dev.txt
    pytest        # tanpa root; memakai port lokal 9000-9002

`tests/test_hitl.py` memakai iptables nyata dan dijalankan oleh `run_all.sh`.

## Struktur
- `lab/`   topologi, generator trafik, perekaman, uji live, analisis, pembersihan
- `src/`   fitur, pelatihan, inferensi, SIEM, SOAR, collector, adversarial
- `tests/` uji collector, SOAR, SIEM, keutuhan bukti, dan HITL
- `models/`, `results/` model dan bukti historis (EVE JSON, log SOAR, metrik, dasbor)
- `replications/` hasil eksperimen ulang, terpisah dari bukti historis
- `paper/` sumber LaTeX (`IEEEtran.cls` disertakan) dan `paper.pdf`
- `docs/PERUBAHAN.md` alasan dan dampak setiap perbaikan setelah audit

## Keterbatasan
Data sintetis dari satu lab; skor sempurna offline TIDAK berarti siap produksi. Lihat bagian Keterbatasan pada paper dan risiko tersisa di `docs/PERUBAHAN.md`.
