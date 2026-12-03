#!/bin/sh
# uso: capturar.sh iniciar <nome> [lado] [filtro...]   grava em /evidencias/<nome>.pcap
#      capturar.sh parar                               encerra todas as capturas iniciadas
#      capturar.sh por <segundos> <nome> [lado] [filtro...]
# lado: clientes (padrão), servidores ou any. Dá para ter mais de uma captura ao mesmo tempo.
set -e

case "$1" in
    iniciar)
        nome="$2"; lado="${3:-clientes}"
        [ $# -ge 3 ] && shift 3 || shift $#
        case "$lado" in
            clientes)   iface=$(ip -o -4 addr | awk '$4 ~ /^10\.10\.1\./ {print $2}') ;;
            servidores) iface=$(ip -o -4 addr | awk '$4 ~ /^10\.10\.2\./ {print $2}') ;;
            any)        iface=any ;;
            *)          echo "lado inválido: $lado" >&2; exit 2 ;;
        esac
        # --immediate-mode: sem ele os últimos pacotes se perdiam ao parar
        tcpdump -i "$iface" -nn -U --immediate-mode -Z root -w "/evidencias/$nome.pcap" "$@" > "/tmp/$nome.log" 2>&1 &
        echo "/evidencias/$nome.pcap" >> /tmp/capturas
        sleep 1
        echo "[captura] iniciada em $iface ($lado) -> evidencias/$nome.pcap"
        ;;
    parar)
        pkill -INT tcpdump || { echo "[captura] nenhuma captura rodando"; exit 0; }
        sleep 1
        for arq in $(cat /tmp/capturas); do
            chown --reference=/evidencias "$arq"   # o arquivo fica com o dono da pasta no host
            echo "[captura] encerrada: ${arq#/} ($(tcpdump -r "$arq" -nn 2>/dev/null | wc -l) pacotes)"
        done
        rm -f /tmp/capturas
        ;;
    por)
        seg="$2"; shift 2
        sh "$0" iniciar "$@"
        sleep "$seg"
        sh "$0" parar
        ;;
    *)
        echo "uso: capturar.sh iniciar|parar|por ..." >&2
        exit 2
        ;;
esac
