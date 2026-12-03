# variáveis e funções comuns às demonstrações (scripts/m*.sh) e aos testes (tests/test_*.sh)
# uso: . scripts/comum.sh   (a partir da raiz do repositório)
DC="docker compose"
CA=/certs/ca.crt
CURL="curl -s --max-time 5 --cacert $CA"
LOGIN="usuario=alice&senha=SenhaSecreta123"

cenario=$($DC exec -T web printenv CENARIO 2>/dev/null | tr -d '\r')
if [ "$cenario" = protegido ]; then URL=https://web.lab; else cenario=inseguro; URL=http://web.lab; fi

# roda no cliente-comum e devolve a saída
cli() { $DC exec -T cliente-comum sh -c "$1" 2>/dev/null | tr -d '\r'; }

# saída das demonstrações (scripts/m*.sh): passos numerados e uma linha por resultado.
# O tráfego em si não vai para o terminal: fica no .pcap (Wireshark) e em evidencias/.
n_passo=0; n_ok=0; n_falhou=0
passo() { n_passo=$((n_passo + 1)); printf '\n[%s] %s\n' "$n_passo" "$1"; }
info() { printf '            %s\n' "$1"; }
deu_ok() { printf '    OK      %s\n' "$1"; n_ok=$((n_ok + 1)); }
falhou() { printf '    FALHOU  %s\n' "$1"; n_falhou=$((n_falhou + 1)); }
# resultado "descrição" obtido esperado -> "OK  descrição: obtido" ou FALHOU com o esperado
resultado() { if [ "$2" = "$3" ]; then deu_ok "$1: $2"; else falhou "$1: ${2:-nada} (esperado $3)"; fi; }
codigo() { resultado "$1" "HTTP ${2:-000}" "HTTP $3"; }
resumo() { printf '\n%s: %s OK, %s FALHOU\n' "$1" "$n_ok" "$n_falhou"; }

# captura no firewall: inicia em silêncio e, ao parar, mostra onde cada .pcap foi salvo
CAP="$DC exec -T captura sh /captura"
inicia_captura() { $CAP/capturar.sh iniciar "$@" > /dev/null; }
para_captura() { $CAP/capturar.sh parar | sed -n 's/^\[captura\] encerrada: /    .pcap   /p'; }

# conexão TCP de um container para destino:porta -> PERMITIDO ou BLOQUEADO
# (o web não tem nc, então usa o /dev/tcp do bash)
conexao() {
    if $DC exec -T "$1" timeout 3 bash -c "> /dev/tcp/$2/$3" > /dev/null 2>&1; then
        echo PERMITIDO
    else
        echo BLOQUEADO
    fi
}

# resultado dos testes
falhas=0
ok() { echo "  [OK]    $1"; }
falha() { echo "  [FALHA] $1"; falhas=$((falhas + 1)); }
checa() { d="$1"; shift; if "$@" > /dev/null 2>&1; then ok "$d"; else falha "$d"; fi; }
igual() { if [ "$2" = "$3" ]; then ok "$1 ($2)"; else falha "$1: esperado '$3', veio '$2'"; fi; }
fim() { echo "-- $falhas falha(s)"; [ "$falhas" -eq 0 ]; exit; }
