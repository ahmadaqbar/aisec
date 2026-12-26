# Pakai: source lab/env.sh   -> memuat rahasia dari .env; membuatnya secara acak bila belum ada.
# .env berizin 600 dan tidak dilacak git. PSEUDO_KEY diperlukan lagi untuk menganalisis run yang sama.
if [ ! -s .env ]; then
  ( umask 077; printf 'PSEUDO_KEY=%s\nSOAR_TOKEN=%s\n' "$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')" "$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')" > .env )
fi
set -a; . ./.env; set +a
