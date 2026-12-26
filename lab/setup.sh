#!/bin/bash
# Lab terisolasi: victim(10.10.0.10), client(benign), atk(penyerang) pada bridge tanpa rute keluar
set -e
for n in victim client atk; do ip netns del $n 2>/dev/null || true; done; ip link del br-lab 2>/dev/null || true
sysctl -qw net.bridge.bridge-nf-call-iptables=0 2>/dev/null || true
ip link add br-lab type bridge; ip link set br-lab up
i=10
for n in victim client atk; do
  ip netns add $n; ip link add v-$n type veth peer name eth0 netns $n
  ip link set v-$n master br-lab up
  ip -n $n link set lo up; ip -n $n link set eth0 up
done
ip -n victim addr add 10.10.0.10/24 dev eth0
ip -n client addr add 10.10.0.50/24 dev eth0
ip -n atk addr add 10.10.0.100/24 dev eth0
command -v ethtool >/dev/null && for n in victim client atk; do ip netns exec $n ethtool -K eth0 gro off gso off tso off >/dev/null 2>&1 || true; done
id labuser >/dev/null 2>&1 || useradd -m labuser
echo 'labuser:S3cure!Lab' | chpasswd
install -d -m 755 /run/sshd; ssh-keygen -A >/dev/null
ip netns exec victim /usr/sbin/sshd -p 22 -o PasswordAuthentication=yes -o UseDNS=no -o MaxStartups=100 -o PidFile=/tmp/lab_sshd.pid
