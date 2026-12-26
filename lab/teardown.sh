#!/bin/bash
# Bersihkan lab: hentikan proses di dalam ketiga namespace, lalu hapus namespace dan bridge.
# Akun labuser (kata sandinya publik) dihapus hanya dengan opsi --hapus-user, karena bisa saja sudah ada sebelumnya.
for n in victim client atk; do
  p=$(ip netns pids $n 2>/dev/null) && [ -n "$p" ] && kill $p 2>/dev/null
done
sleep 1
for n in victim client atk; do ip netns del $n 2>/dev/null; done
ip link del br-lab 2>/dev/null
if [ "$1" = --hapus-user ]; then userdel -r labuser 2>/dev/null
elif id labuser >/dev/null 2>&1; then echo "Akun labuser masih ada. Hapus dengan: bash lab/teardown.sh --hapus-user"; fi
exit 0
