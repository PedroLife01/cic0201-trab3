#!/bin/sh
# uso:
#   capturar.sh por <segundos> <nome> [lado] [filtro]
#   capturar.sh iniciar <nome> [lado] [filtro]
#   capturar.sh parar
# lado = clientes (padrão), servidores ou any
set -e

interface() {
    case "$1" in
        clientes)   ip -o -4 addr show | awk '$4 ~ /^10\.10\.1\./ {print $2; exit}' ;;
        servidores) ip -o -4 addr show | awk '$4 ~ /^10\.10\.2\./ {print $2; exit}' ;;
        any)        echo any ;;
        *)          echo "lado inválido: $1" >&2; exit 2 ;;
    esac
}

conta_pacotes() {
    tcpdump -r "$1" -nn 2>/dev/null | wc -l
}

corrige_dono() {
    if [ -n "$HOST_UID" ]; then
        chown "$HOST_UID:${HOST_GID:-$HOST_UID}" "$1" 2>/dev/null || true
    fi
}

acao="$1"
shift

case "$acao" in
    por)
        seg="$1"; nome="$2"; lado="${3:-clientes}"
        if [ $# -ge 3 ]; then shift 3; else shift $#; fi
        iface=$(interface "$lado")
        arq="/evidencias/$nome.pcap"
        echo "[captura] ${seg}s em $iface ($lado) -> evidencias/$nome.pcap"
        # sem --immediate-mode os últimos pacotes se perdiam ao parar
        timeout -s INT "$seg" tcpdump -i "$iface" -nn -U --immediate-mode -Z root -w "$arq" "$@" || true
        corrige_dono "$arq"
        echo "[captura] $(conta_pacotes "$arq") pacotes"
        ;;
    iniciar)
        nome="$1"; lado="${2:-clientes}"
        if [ $# -ge 2 ]; then shift 2; else shift $#; fi
        iface=$(interface "$lado")
        arq="/evidencias/$nome.pcap"
        pkill -INT tcpdump 2>/dev/null && sleep 1 || true
        tcpdump -i "$iface" -nn -U --immediate-mode -Z root -w "$arq" "$@" > /tmp/tcpdump.log 2>&1 &
        echo "$arq" > /tmp/captura_atual
        sleep 1
        echo "[captura] iniciada em $iface ($lado) -> evidencias/$nome.pcap"
        ;;
    parar)
        if ! pkill -INT tcpdump 2>/dev/null; then
            echo "[captura] nenhuma captura rodando"
            exit 0
        fi
        sleep 1
        arq=$(cat /tmp/captura_atual)
        corrige_dono "$arq"
        echo "[captura] encerrada: ${arq#/} ($(conta_pacotes "$arq") pacotes)"
        ;;
    *)
        echo "uso: capturar.sh por|iniciar|parar ..." >&2
        exit 2
        ;;
esac
