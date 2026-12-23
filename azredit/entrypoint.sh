#!/bin/sh
# Prepares certificates and redis.conf, then becomes redis-server.
#
# AZREDIT_JWKS_URL    signing keys of the Entra tenant (Azguard's keys URL)
# AZREDIT_ISSUER      accepted token issuers, separated by spaces
# AZREDIT_ACCESS      one "<object id>=<policy>" per line
# AZREDIT_ACCESS_KEYS up to two access keys, separated by a space; none turns them off
# AZREDIT_HOSTS       extra certificate names, such as mycache.redis.cache.windows.net
# AZREDIT_MAXMEMORY   default 250mb, Azure's smallest cache
set -eu
umask 077
fail() { echo "azredit: $1" >&2; exit 1; }
run=/run/azredit conf=/run/azredit/redis.conf

ca=/data/ca
mkdir -p $ca
if [ ! -s $ca/ca.crt ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
        -subj "/CN=Azredit local CA" -addext keyUsage=critical,keyCertSign,cRLSign \
        -keyout $ca/ca.key -out $ca/ca.tmp 2>/dev/null
    mv $ca/ca.tmp $ca/ca.crt
fi
names=DNS:localhost,DNS:azredit,IP:127.0.0.1
for host in ${AZREDIT_HOSTS:-}; do
    case $host in *[!A-Za-z0-9.*-]*) fail "invalid host name in AZREDIT_HOSTS" ;; esac
    names=$names,DNS:$host
done
printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' "$names" >$run/leaf.ext
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=azredit \
    -keyout $run/server.key -out $run/server.csr 2>/dev/null
openssl x509 -req -in $run/server.csr -CA $ca/ca.crt -CAkey $ca/ca.key -CAcreateserial \
    -days 365 -extfile $run/leaf.ext -out $run/server.crt 2>/dev/null
cp $ca/ca.crt /trust/ca.tmp && chmod 644 /trust/ca.tmp && mv /trust/ca.tmp /trust/azredit-ca.pem

cat >$conf <<EOF
azure-mode yes
port 0
tls-port 6380
bind 0.0.0.0
protected-mode no
tls-cert-file $run/server.crt
tls-key-file $run/server.key
tls-auth-clients no
tls-protocols "TLSv1.2 TLSv1.3"
dir /data
save ""
appendonly yes
maxmemory ${AZREDIT_MAXMEMORY:-250mb}
EOF
if [ -n "${AZREDIT_ACCESS_KEYS:-}" ]; then
    rules=
    for key in $AZREDIT_ACCESS_KEYS; do
        case $key in *[!A-Za-z0-9+/=_-]*) fail "invalid access key" ;; esac
        rules="$rules >$key"
    done
    echo "user default on +@all ~*$rules" >>$conf
fi
if [ -n "${AZREDIT_JWKS_URL:-}" ]; then
    [ -n "${AZREDIT_ISSUER:-}" ] || fail "AZREDIT_ISSUER is required with AZREDIT_JWKS_URL"
    echo "azure-token-checker /usr/local/bin/azredit-token-checker $AZREDIT_JWKS_URL $AZREDIT_ISSUER" >>$conf
fi
printf '%s\n' "${AZREDIT_ACCESS:-}" | while IFS= read -r line; do
    [ -z "$line" ] && continue
    case $line in *[\"\\]*) fail "invalid AZREDIT_ACCESS" ;; esac
    echo "azure-access ${line%%=*} \"${line#*=}\"" >>$conf
done
unset AZREDIT_ACCESS_KEYS
exec redis-server $conf "$@"
