#!/bin/bash
# Dipanggil ocserv sebagai connect-script dan disconnect-script.
# Jika ada /config/acl/<username>, trafik klien itu hanya boleh ke tujuan di file (satu CIDR per baris),
# selain itu di-DROP di FORWARD. Tanpa file = tanpa pembatasan. Selalu exit 0 agar koneksi tidak ditolak.
U="${USERNAME:-}"
IP="${IP_REMOTE:-}"
[[ "$U" =~ ^[A-Za-z0-9._@+-]+$ ]] || exit 0
[[ "$IP" =~ ^[0-9.]+$ ]] || exit 0
F="/config/acl/$U"
CH="VPNACL_${IP//./_}"

drop_chain() {
    while iptables -D FORWARD -s "$IP" -j "$CH" 2>/dev/null; do :; done
    iptables -F "$CH" 2>/dev/null
    iptables -X "$CH" 2>/dev/null
}

case "${REASON:-}" in
connect)
    drop_chain
    [ -f "$F" ] || exit 0
    iptables -N "$CH" 2>/dev/null || exit 0
    while IFS= read -r c; do
        c="${c%%#*}"; c="${c//[[:space:]]/}"
        [[ "$c" =~ ^[0-9./]+$ ]] && iptables -A "$CH" -d "$c" -j ACCEPT
    done < "$F"
    iptables -A "$CH" -j DROP
    iptables -I FORWARD 1 -s "$IP" -j "$CH"
    ;;
disconnect)
    drop_chain
    ;;
esac
exit 0
