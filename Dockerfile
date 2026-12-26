# Lab lengkap (Suricata, alat serangan, pipeline) dalam satu container tanpa akses jaringan luar.
# Cara pakai: lihat README bagian Docker. Container ini berisi aplikasi yang sengaja rentan.
ARG BASE=ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
FROM ${BASE}
ENV DEBIAN_FRONTEND=noninteractive PATH=/opt/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1
RUN apt-get update && apt-get install -y --no-install-recommends \
      suricata nmap hydra hping3 openssh-server openssh-client sshpass iproute2 iptables \
      netcat-openbsd iputils-ping ethtool curl procps wkhtmltopdf fonts-dejavu-core python3-venv \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/aisec
COPY requirements*.txt requirements.lock ./
RUN python3 -m venv /opt/venv && pip install --no-cache-dir -r requirements.lock pytest==9.0.2
COPY . .
CMD ["./run_all.sh"]
