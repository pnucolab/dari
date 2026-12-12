# shellcheck shell=bash
# IPv4 helpers in plain bash (sourced by start.sh and client-connect.sh).

IPV4_RE='^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$'

is_ipv4() { [[ "$1" =~ $IPV4_RE ]]; }

ip2int() {
    local a b c d
    IFS=. read -r a b c d <<< "$1"
    echo $(( (a << 24) | (b << 16) | (c << 8) | d ))
}

int2ip() {
    local n=$1
    echo "$(( (n >> 24) & 255 )).$(( (n >> 16) & 255 )).$(( (n >> 8) & 255 )).$(( n & 255 ))"
}

prefix2mask() { int2ip $(( (0xFFFFFFFF << (32 - $1)) & 0xFFFFFFFF )); }

# parse_cidr <a.b.c.d[/p]> -> sets CIDR_NET (int, host bits cleared) and CIDR_PREFIX; fails if invalid
# shellcheck disable=SC2034  # CIDR_NET and CIDR_PREFIX are read by the callers
parse_cidr() {
    local ip=${1%/*} prefix=32
    [[ "$1" == */* ]] && prefix=${1#*/}
    is_ipv4 "$ip" || return 1
    [[ "$prefix" =~ ^([0-9]|[12][0-9]|3[0-2])$ ]] || return 1
    CIDR_PREFIX=$prefix
    CIDR_NET=$(( $(ip2int "$ip") & ((0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF) ))
}
