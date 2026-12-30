#!/usr/bin/env bash
# ctunnel-kernel: brings tunnel interfaces up and down from the env files written by
# `ctunnel` (/etc/ctunnel/tunnels/<name>.env). Called by the systemd units
# ctunnel@<name>.service and ctunnel-engine@<name>.service; not meant to be run by hand
# except for `optimize` and `doctor`.
set -euo pipefail

CT_DIR="${CT_DIR:-/etc/ctunnel}"
CT_TUNNELS_DIR="${CT_DIR}/tunnels"
CT_TRAFFIC_DIR="${CT_TRAFFIC_DIR:-${CT_DIR}/traffic}"
CT_SYSFS="${CT_SYSFS:-/sys}"
CT_L4_DIR="${CT_L4_DIR:-/run/ctunnel/l4}"
CT_BOOT_ID="${CT_BOOT_ID:-/proc/sys/kernel/random/boot_id}"
CT_SYSCTL="${CT_SYSCTL:-/etc/sysctl.d/99-ctunnel.conf}"

log() { echo "ctunnel-kernel: $*"; }
die() { echo "ctunnel-kernel: error: $*" >&2; exit 1; }

load_env() {
    local name="$1"
    [[ "${name}" =~ ^[a-z0-9][a-z0-9-]{0,9}$ ]] || die "invalid tunnel name '${name}'"
    local f="${CT_TUNNELS_DIR}/${name}.env"
    [[ -f "${f}" ]] || die "missing ${f}"
    # shellcheck disable=SC1090
    source "${f}"
    : "${NAME:?}" "${DEV:?}" "${KIND:?}" "${ROLE:?}" "${LOCAL_IP:?}" "${REMOTE_IP:?}" "${MTU:?}"
    INDEX="${INDEX:-1}" PORT="${PORT:-0}" LANES="${LANES:-1}" GRE_KEY="${GRE_KEY:-0}" RATE_MBIT="${RATE_MBIT:-0}"
    REVERSE="${REVERSE:-0}" CARRIER="${CARRIER:-0}" NO_INTERFACE="${NO_INTERFACE:-0}" PROFILE="${PROFILE:-eco}" FORWARDS="${FORWARDS:-}"
}

profile_txq() {
    case "${PROFILE:-eco}" in
        eco)   echo 4000 ;;
        hyper) echo 20000 ;;
        *)     echo 10000 ;;
    esac
}

# Wait for the xtables lock rather than losing rules during concurrent updates.
iptables() { command iptables -w 10 "$@"; }

modload() { local m; for m in "$@"; do modprobe "${m}" 2>/dev/null || true; done; }

# Interfaces of this tunnel: the main device plus ECMP lanes.
lane_devs() {
    local i
    echo "${DEV}"
    for ((i = 1; i < LANES; i++)); do echo "${DEV}.${i}"; done
}

key_args() {
    if [[ "${GRE_KEY}" -gt 0 ]]; then echo "key $(( GRE_KEY + $1 ))"; fi
}

# FOU listeners belong to one outer address family.
fou_socket() {
    if [[ "${LOCAL_IP}" == *:* ]]; then ip -6 fou "$@"; else ip fou "$@"; fi
}
fou_args() {
    local ipproto="$1"
    [[ "${PORT}" -gt 0 ]] || return 0
    modload fou
    [[ "${LOCAL_IP}" != *:* ]] || modload fou6
    if [[ "${ipproto}" == "gue" ]]; then
        fou_socket add port "${PORT}" gue 2>/dev/null || true
        echo "encap gue encap-sport auto encap-dport ${PORT}"
    else
        fou_socket add port "${PORT}" ipproto "${ipproto}" 2>/dev/null || true
        echo "encap fou encap-sport auto encap-dport ${PORT}"
    fi
}

uses_fou() {
    case "${KIND}" in
        6to4|6to4-gre|sit|ipip|gre|xgre|xgre-ip|fou-gre|ecmp-lanes|xfrm-ipsec|gretap|gue-ipip) return 0 ;;
    esac
    return 1
}

# Layer-4 and zero-interface transports: ctunnel-engine listens and forwards by
# itself, with no network interface, routes or firewall rules here.
is_l4() {
    [[ "${NO_INTERFACE:-0}" == "1" ]] && return 0
    case "${KIND}" in
        tcp|tcpmux|pck|ws|wsmux|wss|wssmux|udp|udpmux|game-kcp|quic-datagram|atlas|helios|faketcp) return 0 ;;
    esac
    return 1
}

fw_comment() { echo "ctunnel:${NAME}"; }

# Remove every iptables rule tagged with this tunnel's comment.
fw_clear() {
    local table rule tag failed=0
    tag="$(fw_comment)"
    if type -P ip6tables >/dev/null 2>&1; then
        while read -r rule; do
            [[ -n "${rule}" ]] || continue
            rule="${rule//\"/}"
            # shellcheck disable=SC2086
            ip6tables -w 10 -t filter ${rule/#-A /-D } 2>/dev/null || failed=1
        done < <(ip6tables -w 10 -t filter -S INPUT 2>/dev/null | grep -E -- "--comment \"?${tag}\"?( |$)" || true)
    fi
    [[ "${failed}" -eq 0 ]] || die "failed to remove IPv6 firewall rules for ${NAME}"
    type -P iptables >/dev/null 2>&1 || return 0
    for table in raw filter nat mangle; do
        while read -r rule; do
            [[ -n "${rule}" ]] || continue
            rule="${rule//\"/}" # newer iptables quotes comments; ours contain no spaces
            # shellcheck disable=SC2086
            iptables -t "${table}" ${rule/#-A /-D } 2>/dev/null || failed=1
        done < <(iptables -t "${table}" -S 2>/dev/null | grep -E -- "--comment \"?${tag}\"?( |$)" || true)
    done
    [[ "${failed}" -eq 0 ]] || die "failed to remove firewall rules for ${NAME}"
}

fw_apply() {
    type -P iptables >/dev/null 2>&1 || {
        [[ -z "${FORWARDS}" ]] || die "iptables is required to apply port forwards"
        log "iptables not found: skipping MSS clamp"
        return 0
    }
    local tag d entry src dst p
    tag="$(fw_comment)"
    if [[ "${LOCAL_IP}" != *:* && "${REMOTE_IP}" != *:* && "${REMOTE_IP}" != "0.0.0.0" ]]; then
        # Skip conntrack only for the raw tunnel protocols. Untracking every packet of the
        # peer would also untrack SSH, the TCP carrier and UDP replies, which a stateful
        # firewall (ufw, firewalld) then drops as not ESTABLISHED.
        for p in 4 41 47 50 97 115; do
            iptables -t raw -A PREROUTING -s "${REMOTE_IP}/32" -p "${p}" -m comment --comment "${tag}" -j CT --notrack 2>/dev/null || true
            iptables -t raw -A OUTPUT -d "${REMOTE_IP}/32" -p "${p}" -m comment --comment "${tag}" -j CT --notrack 2>/dev/null || true
        done
    fi
    while read -r d; do
        iptables -t mangle -A FORWARD -o "${d}" -p tcp --tcp-flags SYN,RST SYN \
            -m comment --comment "${tag}" -j TCPMSS --clamp-mss-to-pmtu
        iptables -t mangle -A FORWARD -i "${d}" -p tcp --tcp-flags SYN,RST SYN \
            -m comment --comment "${tag}" -j TCPMSS --clamp-mss-to-pmtu
    done < <(lane_devs)

    [[ "${ROLE}" == "iran" && -n "${FORWARDS}" && -n "${TUN_REMOTE4:-}" ]] || return 0
    sysctl -qw net.ipv4.ip_forward=1
    for entry in ${FORWARDS}; do
        src="${entry%%=*}"
        dst="${entry#*=}"
        for p in tcp udp; do
            iptables -t nat -A PREROUTING -p "${p}" --dport "${src}" -m addrtype --dst-type LOCAL \
                -m comment --comment "${tag}" -j DNAT --to-destination "${TUN_REMOTE4}:${dst}"
        done
    done
    iptables -t nat -A POSTROUTING -d "${TUN_REMOTE4}/32" -m comment --comment "${tag}" -j SNAT --to-source "${TUN_LOCAL4}"
    iptables -I FORWARD -d "${TUN_REMOTE4}/32" -m comment --comment "${tag}" -j ACCEPT
    iptables -I FORWARD -s "${TUN_REMOTE4}/32" -m comment --comment "${tag}" -j ACCEPT
}

tune_dev() {
    local d="$1" cpus mask q txq
    txq="$(profile_txq)"
    ip link set dev "${d}" mtu "${MTU}" txqueuelen "${txq}" up
    sysctl -qw "net.ipv4.conf.${d//./\/}.rp_filter=2" 2>/dev/null || true
    if [[ "${RATE_MBIT}" -gt 0 ]]; then
        local rate="${RATE_MBIT}" burst
        [[ "${LANES}" -gt 1 ]] && rate=$(( (RATE_MBIT + LANES - 1) / LANES ))
        burst=$(( rate > 64 ? rate * 16 : 1024 ))
        tc qdisc replace dev "${d}" root tbf rate "${rate}mbit" burst "${burst}kbit" latency 50ms
    else
        tc qdisc del dev "${d}" root 2>/dev/null || true
    fi
    # Spread decapsulated/encapsulated packets over CPUs (RPS/XPS); masks above 32 CPUs need comma groups, so cap it.
    cpus="$(nproc 2>/dev/null || echo 1)"
    [[ "${cpus}" -gt 32 ]] && cpus=32
    mask="$(printf '%x' $(( (1 << cpus) - 1 )))"
    for q in /sys/class/net/"${d}"/queues/rx-*/rps_cpus /sys/class/net/"${d}"/queues/tx-*/xps_cpus; do
        if [[ -w "${q}" ]]; then echo "${mask}" > "${q}" 2>/dev/null || true; fi
    done
    tune_underlay "${mask}"
}

# Kernel tunnels are decapsulated in the softirq of the network card that
# receives them. A VPS card often has one queue, so every tunnel packet lands on
# one CPU. RPS on that card spreads them; a card with its own RPS mask is left alone.
tune_underlay() {
    local mask="$1" u q family=-4
    [[ "${mask}" == "1" || "${REMOTE_IP}" == "::" || "${REMOTE_IP}" == "0.0.0.0" ]] && return 0
    [[ "${REMOTE_IP}" != *:* ]] || family=-6
    u="$(ip "${family}" route get "${REMOTE_IP}" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1 || true)"
    [[ -n "${u}" && -d /sys/class/net/"${u}"/queues ]] || return 0
    for q in /sys/class/net/"${u}"/queues/rx-*/rps_cpus; do
        if [[ -w "${q}" ]] && [[ "$(tr -d '0,\n' < "${q}")" == "" ]]; then echo "${mask}" > "${q}" 2>/dev/null || true; fi
    done
}

addr4() { ip addr add "${TUN_LOCAL4}" peer "${TUN_REMOTE4}/32" dev "$1"; }

ipsec_up() {
    local prefix=32
    [[ "${LOCAL_IP}" != *:* ]] || prefix=128
    local reqid_out="${IPSEC_SPI_OUT}" reqid_in="${IPSEC_SPI_IN}"
    ipsec_down
    ip xfrm state add src "${LOCAL_IP}" dst "${REMOTE_IP}" proto esp spi "${IPSEC_SPI_OUT}" reqid "${reqid_out}" \
        mode transport aead 'rfc4106(gcm(aes))' "${IPSEC_KEY_OUT}" 128 replay-window 1024
    ip xfrm state add src "${REMOTE_IP}" dst "${LOCAL_IP}" proto esp spi "${IPSEC_SPI_IN}" reqid "${reqid_in}" \
        mode transport aead 'rfc4106(gcm(aes))' "${IPSEC_KEY_IN}" 128 replay-window 1024
    # Only GRE between the two servers is encrypted; SSH and everything else stay untouched.
    ip xfrm policy add src "${LOCAL_IP}/${prefix}" dst "${REMOTE_IP}/${prefix}" proto gre dir out \
        tmpl src "${LOCAL_IP}" dst "${REMOTE_IP}" proto esp reqid "${reqid_out}" mode transport
    ip xfrm policy add src "${REMOTE_IP}/${prefix}" dst "${LOCAL_IP}/${prefix}" proto gre dir in \
        tmpl src "${REMOTE_IP}" dst "${LOCAL_IP}" proto esp reqid "${reqid_in}" mode transport
}

ipsec_down() {
    [[ -n "${IPSEC_SPI_OUT:-}" ]] || return 0
    local prefix=32
    [[ "${LOCAL_IP}" != *:* ]] || prefix=128
    ip xfrm policy delete src "${LOCAL_IP}/${prefix}" dst "${REMOTE_IP}/${prefix}" proto gre dir out 2>/dev/null || true
    ip xfrm policy delete src "${REMOTE_IP}/${prefix}" dst "${LOCAL_IP}/${prefix}" proto gre dir in 2>/dev/null || true
    ip xfrm state delete src "${LOCAL_IP}" dst "${REMOTE_IP}" proto esp spi "${IPSEC_SPI_OUT}" 2>/dev/null || true
    ip xfrm state delete src "${REMOTE_IP}" dst "${LOCAL_IP}" proto esp spi "${IPSEC_SPI_IN}" 2>/dev/null || true
}

# Return 0 if ifname is dev_base or one of its ECMP lane devices (dev_base.<N>).
is_tunnel_dev() {
    local ifname="$1" dev_base="$2" suffix
    [[ "${ifname}" == "${dev_base}" ]] && return 0
    [[ "${ifname}" == "${dev_base}."* ]] || return 1
    suffix="${ifname#"${dev_base}."}"
    [[ "${suffix}" =~ ^[1-9][0-9]*$ ]]
}

# Remove only routes belonging to this tunnel (exact /32 dst in table main,
# metric 0, matching src for proto static, and tunnel device or all-lane
# multipath nexthops). Also cleans up legacy v2.2.1 proto 77 routes for this
# exact tunnel without touching unrelated host routes.
route_del_tunnel() {
    local dst="$1" src="$2" dev_base="$3" proto line
    [[ -n "${dst}" && "${dst}" != "0.0.0.0" && -n "${dev_base}" ]] || return 0
    for proto in static 77; do
        while IFS= read -r line; do
            [[ -n "${line}" ]] || continue
            line="${line//$'\\\t'/ }"
            local toks=() i=1 tok r_proto="" r_src="" r_dev="" r_metric=""
            local has_via=0 bad_route=0 in_encap=0 is_mp=0 nh_dev="" nh_weight=""
            local nh_args=() encap_args=() cmd=()
            read -r -a toks <<< "${line}" || true
            [[ "${toks[0]:-}" == "${dst}" || "${toks[0]:-}" == "${dst}/32" ]] || continue
            while (( i < ${#toks[@]} )); do
                tok="${toks[i]}"
                case "${tok}" in
                    nexthop)
                        if [[ -n "${nh_dev}" ]]; then
                            is_tunnel_dev "${nh_dev}" "${dev_base}" || { bad_route=1; break; }
                            nh_args+=(nexthop dev "${nh_dev}")
                            [[ -n "${nh_weight}" ]] && nh_args+=(weight "${nh_weight}")
                        elif (( is_mp )); then
                            bad_route=1
                            break
                        fi
                        is_mp=1
                        in_encap=0
                        nh_dev=""
                        nh_weight=""
                        ;;
                    encap)
                        in_encap=1
                        encap_args+=(encap)
                        ;;
                    dev)
                        in_encap=0
                        (( i + 1 < ${#toks[@]} )) && {
                            i=$(( i + 1 ))
                            if (( is_mp )); then nh_dev="${toks[i]}"; else r_dev="${toks[i]}"; fi
                        }
                        ;;
                    weight)
                        (( i + 1 < ${#toks[@]} )) && { i=$(( i + 1 )); nh_weight="${toks[i]}"; }
                        ;;
                    via)
                        in_encap=0
                        has_via=1
                        break
                        ;;
                    proto)
                        in_encap=0
                        (( i + 1 < ${#toks[@]} )) && { i=$(( i + 1 )); r_proto="${toks[i]}"; }
                        ;;
                    src)
                        if (( in_encap )); then
                            (( i + 1 < ${#toks[@]} )) && { i=$(( i + 1 )); encap_args+=(src "${toks[i]}"); }
                        else
                            (( i + 1 < ${#toks[@]} )) && { i=$(( i + 1 )); r_src="${toks[i]}"; }
                        fi
                        ;;
                    metric)
                        in_encap=0
                        (( i + 1 < ${#toks[@]} )) && { i=$(( i + 1 )); r_metric="${toks[i]}"; }
                        ;;
                    table)
                        in_encap=0
                        (( i + 1 < ${#toks[@]} )) && {
                            i=$(( i + 1 ))
                            [[ "${toks[i]}" == "main" ]] || { bad_route=1; break; }
                        }
                        ;;
                    scope)
                        in_encap=0
                        (( i + 1 < ${#toks[@]} )) && i=$(( i + 1 ))
                        ;;
                    onlink|linkdown|dead|pervasive)
                        in_encap=0
                        ;;
                    *)
                        if (( in_encap )); then
                            encap_args+=("${tok}")
                        fi
                        ;;
                esac
                i=$(( i + 1 ))
            done
            (( has_via || bad_route )) && continue
            [[ -z "${r_metric}" || "${r_metric}" == "0" ]] || continue
            if [[ "${proto}" == "static" ]]; then
                [[ "${r_proto}" == "static" || "${r_proto}" == "4" ]] || continue
                [[ -n "${src}" && "${r_src}" == "${src}" ]] || continue
            else
                [[ "${r_proto}" == "77" ]] || continue
            fi
            if (( is_mp )); then
                if [[ -n "${nh_dev}" ]]; then
                    is_tunnel_dev "${nh_dev}" "${dev_base}" || continue
                    nh_args+=(nexthop dev "${nh_dev}")
                    [[ -n "${nh_weight}" ]] && nh_args+=(weight "${nh_weight}")
                else
                    continue
                fi
                (( ${#nh_args[@]} > 0 )) || continue
                cmd=(ip route del "${dst}/32" table main proto "${proto}")
                [[ -n "${r_src}" ]] && cmd+=(src "${r_src}")
                cmd+=("${nh_args[@]}")
                "${cmd[@]}" 2>/dev/null || true
            else
                if [[ -z "${r_dev}" ]] || ! is_tunnel_dev "${r_dev}" "${dev_base}"; then continue; fi
                cmd=(ip route del "${dst}/32" table main dev "${r_dev}" proto "${proto}")
                [[ -n "${r_src}" ]] && cmd+=(src "${r_src}")
                (( ${#encap_args[@]} > 0 )) && cmd+=("${encap_args[@]}")
                "${cmd[@]}" 2>/dev/null || true
            fi
        done < <(ip -o route show table main exact "${dst}/32" proto "${proto}" 2>/dev/null || true)
    done
}

routes_down() {
    route_del_tunnel "${TUN_REMOTE4:-}" "${TUN_LOCAL4:-}" "${DEV}"
    if [[ "${KIND}" == "xgre-ip" && -n "${INDEX:-}" ]]; then
        local x_local="172.30.${INDEX}.1" x_remote="172.30.${INDEX}.2"
        [[ "${ROLE}" == "kharej" ]] && { x_local="172.30.${INDEX}.2"; x_remote="172.30.${INDEX}.1"; }
        route_del_tunnel "${x_remote}" "${x_local}" "${DEV}-x"
    fi
}

links_down() {
    local i
    routes_down
    ip link del "${DEV}" 2>/dev/null || true
    ip link del "${DEV}-r" 2>/dev/null || true
    ip link del "${DEV}-x" 2>/dev/null || true
    for ((i = 1; i <= 16; i++)); do
        ip link del "${DEV}.${i}" 2>/dev/null || true
        ip link del "${DEV}-x.${i}" 2>/dev/null || true
    done
    ip link del "${DEV}-6" 2>/dev/null || true
    if [[ "${PORT:-0}" -gt 0 ]] && uses_fou; then
        fou_socket del port "${PORT}" 2>/dev/null || true
    fi
    if [[ "${KIND}" == "l2tpv3" ]]; then
        ip l2tp del session tunnel_id "${TUNNEL_ID}" session_id "${TUNNEL_ID}" 2>/dev/null || true
        ip l2tp del tunnel tunnel_id "${TUNNEL_ID}" 2>/dev/null || true
    fi
}

# GRE-family devices, with optional FOU and ECMP lanes.
gre_up() {
    local ktype="$1" fou="" i d nexthops=() extra=()
    [[ "${ktype}" == "gre" || "${ktype}" == "gretap" ]] && fou="$(fou_args 47)"
    if [[ "${LOCAL_IP}" == *:* ]]; then
        case "${ktype}" in gre) ktype=ip6gre ;; gretap) ktype=ip6gretap ;; esac
        extra=(encaplimit none)
    elif [[ "${KIND}" == "xgre" ]]; then
        extra=(ignore-df nopmtudisc)
    fi
    for ((i = 0; i < LANES; i++)); do
        d="${DEV}"
        [[ "${i}" -gt 0 ]] && d="${DEV}.${i}"
        # shellcheck disable=SC2046,SC2086
        ip link add name "${d}" type "${ktype}" local "${LOCAL_IP}" remote "${REMOTE_IP}" ttl 255 "${extra[@]}" $(key_args "${i}") ${fou} ||
            ip link add name "${d}" type "${ktype}" local "${LOCAL_IP}" remote "${REMOTE_IP}" ttl 255 $(key_args "${i}") ${fou}
        tune_dev "${d}"
        if [[ "${LANES}" -gt 1 ]]; then
            ip addr add "${TUN_LOCAL4}/32" dev "${d}"
            nexthops+=(nexthop dev "${d}" weight 1)
        else
            addr4 "${d}"
        fi
    done
    if [[ "${LANES}" -gt 1 ]]; then
        sysctl -qw net.ipv4.fib_multipath_hash_policy=1 || true
        ip route replace "${TUN_REMOTE4}/32" proto static src "${TUN_LOCAL4}" "${nexthops[@]}"
    fi
}

xgre_ip_up() {
    local ktype=gre extra=(ignore-df nopmtudisc)
    if [[ "${LOCAL_IP}" == *:* ]]; then ktype=ip6gre; extra=(encaplimit none); fi
    local fou="" i xd nexthops=() x_local="172.30.${INDEX}.1" x_remote="172.30.${INDEX}.2"
    [[ "${ROLE}" == "kharej" ]] && { x_local="172.30.${INDEX}.2"; x_remote="172.30.${INDEX}.1"; }
    fou="$(fou_args 47)"
    for ((i = 0; i < LANES; i++)); do
        xd="${DEV}-x"
        [[ "${i}" -gt 0 ]] && xd="${DEV}-x.${i}"
        # shellcheck disable=SC2046,SC2086
        ip link add name "${xd}" type "${ktype}" local "${LOCAL_IP}" remote "${REMOTE_IP}" ttl 255 "${extra[@]}" $(key_args "${i}") ${fou} ||
            ip link add name "${xd}" type "${ktype}" local "${LOCAL_IP}" remote "${REMOTE_IP}" ttl 255 $(key_args "${i}") ${fou}
        ip link set dev "${xd}" mtu $(( MTU + 20 )) txqueuelen "$(profile_txq)" up
        if [[ "${LANES}" -gt 1 ]]; then
            ip addr add "${x_local}/32" dev "${xd}"
            nexthops+=(nexthop dev "${xd}" weight 1)
        else
            ip addr add "${x_local}" peer "${x_remote}/32" dev "${xd}"
        fi
    done
    if [[ "${LANES}" -gt 1 ]]; then
        sysctl -qw net.ipv4.fib_multipath_hash_policy=1 || true
        ip route replace "${x_remote}/32" proto static src "${x_local}" "${nexthops[@]}"
    fi
    ip link add name "${DEV}" type ipip local "${x_local}" remote "${x_remote}" ttl 255
    tune_dev "${DEV}"
    addr4 "${DEV}"
}

_ct_up_cleanup() {
    local rc=$?
    if [[ "${_ct_up_ok:-0}" -eq 0 ]]; then
        links_down >/dev/null 2>&1 || true
    fi
    exit "${rc}"
}

cmd_up() {
    load_env "$1"
    if is_l4; then
        links_down
        fw_clear
        log "${NAME} (${KIND}) is served by ctunnel-engine on port ${PORT}"
        return 0
    fi
    # Fail before deleting a working interface or its firewall rules.
    if [[ "$KIND" == wireguard ]]; then
        command -v wg >/dev/null 2>&1 || die "wireguard-tools is not installed; run: apt-get update && apt-get install -y wireguard-tools"
    fi
    links_down
    fw_clear
    _ct_up_ok=0
    trap _ct_up_cleanup EXIT
    modload ip_gre ip6_gre ipip sit ip6_tunnel tun
    if [[ "${REVERSE}" == "1" || "${CARRIER}" == "1" ]]; then
        case "${KIND}" in
            6to4|6to4-gre|sit|ipip|gue-ipip|gre|xgre|xgre-ip|fou-gre|ecmp-lanes|xfrm-ipsec|gretap|vxlan|geneve|l2tpv3|bareudp)
                local rev_local="172.31.${INDEX}.1" rev_remote="172.31.${INDEX}.2"
                [[ "${ROLE}" == "kharej" ]] && { rev_local="172.31.${INDEX}.2"; rev_remote="172.31.${INDEX}.1"; }
                ip tuntap add dev "${DEV}-r" mode tun multi_queue 2>/dev/null || ip tuntap add dev "${DEV}-r" mode tun
                ip link set dev "${DEV}-r" mtu 9000 txqueuelen "$(profile_txq)" up
                ip addr add "${rev_local}" peer "${rev_remote}/32" dev "${DEV}-r"
                LOCAL_IP="${rev_local}"
                REMOTE_IP="${rev_remote}"
                case "${KIND}" in
                    vxlan) PORT=4789 ;;
                    geneve) PORT=6081 ;;
                    fou-gre) PORT=5555 ;;
                    gue-ipip) PORT=5556 ;;
                    bareudp) PORT=6635 ;;
                    *) PORT=0 ;;
                esac
                ;;
        esac
    fi
    local fou
    case "${KIND}" in
        6to4|6to4-gre)
            fou="$(fou_args 41)"
            # shellcheck disable=SC2086
            ip link add name "${DEV}-6" type sit local "${LOCAL_IP}" remote "${REMOTE_IP}" ttl 255 ${fou}
            ip link set "${DEV}-6" mtu $(( MTU + 40 )) up
            ip -6 addr add "${CARRIER_LOCAL6}/64" dev "${DEV}-6"
            if [[ "${KIND}" == "6to4" ]]; then
                ip -6 tunnel add "${DEV}" mode ipip6 local "${CARRIER_LOCAL6}" remote "${CARRIER_REMOTE6}" dev "${DEV}-6" encaplimit none
            else
                ip link add name "${DEV}" type ip6gre local "${CARRIER_LOCAL6}" remote "${CARRIER_REMOTE6}"
            fi
            tune_dev "${DEV}"; addr4 "${DEV}"
            ;;
        sit)
            fou="$(fou_args 41)"
            # shellcheck disable=SC2086
            ip link add name "${DEV}" type sit local "${LOCAL_IP}" remote "${REMOTE_IP}" ttl 255 ${fou}
            tune_dev "${DEV}"; ip -6 addr add "${CARRIER_LOCAL6}/64" dev "${DEV}"
            ;;
        ipip|gue-ipip)
            if [[ "${KIND}" == "gue-ipip" ]]; then fou="$(fou_args gue)"; else fou="$(fou_args 4)"; fi
            # shellcheck disable=SC2086
            if [[ "${LOCAL_IP}" == *:* ]]; then
                ip link add name "${DEV}" type ip6tnl mode ipip6 local "${LOCAL_IP}" remote "${REMOTE_IP}" hoplimit 255 encaplimit none ${fou}
            else
                ip link add name "${DEV}" type ipip local "${LOCAL_IP}" remote "${REMOTE_IP}" ttl 255 ${fou}
            fi
            tune_dev "${DEV}"; addr4 "${DEV}"
            ;;
        xfrm-ipsec)
            # Install transport policies before the GRE interface can carry packets.
            ipsec_up
            gre_up gre
            ;;
        gre|xgre|fou-gre|ecmp-lanes) gre_up gre ;;
        xgre-ip) xgre_ip_up ;;
        gretap) gre_up gretap ;;
        ip6gre) gre_up ip6gre ;;
        ip6gretap) gre_up ip6gretap ;;
        ipip6)
            ip -6 tunnel add "${DEV}" mode ipip6 local "${LOCAL_IP}" remote "${REMOTE_IP}" encaplimit none
            tune_dev "${DEV}"; addr4 "${DEV}"
            ;;
        ip6ip6)
            ip -6 tunnel add "${DEV}" mode ip6ip6 local "${LOCAL_IP}" remote "${REMOTE_IP}" encaplimit none
            tune_dev "${DEV}"; ip -6 addr add "${CARRIER_LOCAL6}/64" dev "${DEV}"
            ;;
        vxlan)
            modload vxlan
            ip link add "${DEV}" type vxlan id "${VNI}" local "${LOCAL_IP}" remote "${REMOTE_IP}" dstport "${PORT}" nolearning
            tune_dev "${DEV}"; addr4 "${DEV}"
            ;;
        bareudp)
            modload bareudp
            ip link add "${DEV}" type bareudp dstport "${PORT}" ethertype ipv4 ||
                die "bareudp is not available in this kernel (needs Linux 5.7+ with the bareudp module)"
            tune_dev "${DEV}"; addr4 "${DEV}"
            # bareudp has no peer of its own: the route to the far tunnel address
            # names the outer destination (lightweight tunnel encap).
            local outer=ip limit=ttl firewall=iptables prefix=32
            if [[ "${LOCAL_IP}" == *:* ]]; then outer=ip6; limit=hoplimit; firewall=ip6tables; prefix=128; fi
            ip route replace "${TUN_REMOTE4}/32" dev "${DEV}" proto static src "${TUN_LOCAL4}" \
                encap "${outer}" id 0 dst "${REMOTE_IP}" src "${LOCAL_IP}" "${limit}" 64
            # Unlike GRE, bareudp takes UDP from any address and hands what is inside
            # to the stack. Only the peer may feed it, or anyone could inject packets.
            if type -P "${firewall}" >/dev/null 2>&1; then
                command "${firewall}" -w 10 -I INPUT -p udp --dport "${PORT}" ! -s "${REMOTE_IP}/${prefix}" \
                    -m comment --comment "$(fw_comment)" -j DROP ||
                    die "failed to restrict bareudp port ${PORT} to ${REMOTE_IP}"
            else
                log "${firewall} not found: bareudp port ${PORT} accepts packets from any address"
            fi
            ;;
        geneve)
            modload geneve
            ip link add "${DEV}" type geneve id "${VNI}" remote "${REMOTE_IP}" dstport "${PORT}"
            tune_dev "${DEV}"; addr4 "${DEV}"
            ;;
        l2tpv3)
            modload l2tp_core l2tp_netlink l2tp_eth l2tp_ip l2tp_udp
            if [[ "${PORT}" -gt 0 ]]; then
                ip l2tp add tunnel tunnel_id "${TUNNEL_ID}" peer_tunnel_id "${TUNNEL_ID}" encap udp \
                    local "${LOCAL_IP}" remote "${REMOTE_IP}" udp_sport "${PORT}" udp_dport "${PORT}"
            else
                ip l2tp add tunnel tunnel_id "${TUNNEL_ID}" peer_tunnel_id "${TUNNEL_ID}" encap ip \
                    local "${LOCAL_IP}" remote "${REMOTE_IP}"
            fi
            ip l2tp add session name "${DEV}" tunnel_id "${TUNNEL_ID}" session_id "${TUNNEL_ID}" peer_session_id "${TUNNEL_ID}"
            tune_dev "${DEV}"; addr4 "${DEV}"
            ;;
        wireguard)
            command -v wg >/dev/null 2>&1 || die "wireguard-tools is not installed (apt install wireguard-tools)"
            modload wireguard
            ip link add dev "${DEV}" type wireguard
            local keyfile
            keyfile="$(umask 077; mktemp)"
            printf '%s\n' "${WG_PRIVATE}" > "${keyfile}"
            local endpoint_args=()
            if [[ "${REVERSE}" != "1" || "${ROLE}" != "iran" ]]; then
                local endpoint="${REMOTE_IP}:${PORT}"
                if [[ "${REMOTE_IP}" == *:* ]]; then endpoint="[${REMOTE_IP}]:${PORT}"; fi
                endpoint_args=(endpoint "${endpoint}" persistent-keepalive 15)
            fi
            if ! wg set "${DEV}" listen-port "${PORT}" private-key "${keyfile}" \
                peer "${WG_PEER_PUBLIC}" allowed-ips 0.0.0.0/0 "${endpoint_args[@]}"; then
                rm -f "${keyfile}"
                die "failed to configure WireGuard interface ${DEV}"
            fi
            rm -f "${keyfile}"
            tune_dev "${DEV}"; addr4 "${DEV}"
            ;;
        eoip|etherip)
            ip tuntap add dev "${DEV}" mode tap multi_queue 2>/dev/null || ip tuntap add dev "${DEV}" mode tap
            tune_dev "${DEV}"; addr4 "${DEV}"
            ;;
        game-dtls|dtls-1.3|quic-v1|srtp-direct|wg-stealth|rudp-fec|dnscrypt-udp|ntp-direct|openvpn-dco|stun-turn|gtp-u|esp-udp|icmp|stealth-tcp|stealth-ws|game-udp|game-fec|game-dup)
            ip tuntap add dev "${DEV}" mode tun multi_queue 2>/dev/null || ip tuntap add dev "${DEV}" mode tun
            tune_dev "${DEV}"; addr4 "${DEV}"
            ;;
        *) die "unknown KIND ${KIND}" ;;
    esac
    fw_apply
    _ct_up_ok=1
    trap - EXIT
    if [[ "${REVERSE}" == "1" && "${ROLE}" == "kharej" && -n "${TUN_REMOTE4:-}" ]]; then
        (ping -c 3 -W 1 -I "${DEV}" "${TUN_REMOTE4}" >/dev/null 2>&1 || true) &
    fi
    log "${NAME} (${KIND}) up on ${DEV}: ${TUN_LOCAL4:-} -> ${TUN_REMOTE4:-}, MTU ${MTU}"
}

# Fold the interface counters into the tunnel's saved total before the
# interface is deleted, so traffic survives restarts, edits and reboots. Same
# file format as pkg/tunnel/traffic.go: "baseRx baseTx bootid:ifindex seenRx seenTx".
traffic_checkpoint() {
    local dir="${CT_SYSFS}/class/net/${DEV}" f="${CT_TRAFFIC_DIR}/${NAME}"
    local key rx tx brx=0 btx=0 skey="" srx=0 stx=0 tmp
    # A layer-4 tunnel's engine keeps the same files under CT_L4_DIR.
    [[ -r "${dir}/ifindex" ]] || dir="${CT_L4_DIR}/${DEV}"
    [[ -r "${dir}/ifindex" ]] || return 0
    local boot="" index
    if [[ -r "$CT_BOOT_ID" ]]; then boot="$(<"$CT_BOOT_ID")"; fi
    index="$(<"${dir}/ifindex")" || return 0
    key="${boot//[[:space:]]/}:${index//[[:space:]]/}"
    rx="$(<"${dir}/statistics/rx_bytes")" || return 0
    tx="$(<"${dir}/statistics/tx_bytes")" || return 0
    [[ "$rx" =~ ^[0-9]+$ && "$tx" =~ ^[0-9]+$ ]] || return 0
    if [[ -f "${f}" ]]; then read -r brx btx skey srx stx < "${f}" || true; fi
    [[ "${brx}${btx}${srx}${stx}" =~ ^[0-9]+$ ]] || { brx=0 btx=0 skey="" srx=0 stx=0; }
    if [[ "${skey}" == "${key}" ]]; then
        (( rx > srx )) && brx=$(( brx + rx - srx ))
        (( tx > stx )) && btx=$(( btx + tx - stx ))
    else
        brx=$(( brx + rx )); btx=$(( btx + tx ))
    fi
    mkdir -p "${CT_TRAFFIC_DIR}" && chmod 700 "${CT_TRAFFIC_DIR}"
    tmp="$(mktemp "${f}.XXXXXX")"
    printf '%s %s %s %s %s\n' "${brx}" "${btx}" "${key}" "${rx}" "${tx}" > "${tmp}"
    mv -f "${tmp}" "${f}"
}

cmd_down() {
    load_env "$1"
    traffic_checkpoint || log "warning: could not save the traffic total of ${NAME}"
    fw_clear
    ipsec_down
    links_down
    log "${NAME} down"
}

cmd_optimize() {
    modload tcp_bbr sch_fq
    local congestion available tmp key value errors=0
    congestion="$(sysctl -n net.ipv4.tcp_congestion_control)"
    available="$(sysctl -n net.ipv4.tcp_available_congestion_control)"
    if [[ " $available " == *" bbr "* ]]; then congestion=bbr; fi
    tmp="$(mktemp "${CT_SYSCTL}.XXXXXX")"
    # Maximums permit large BDP flows; defaults do not reserve 16 MiB per socket.
    cat > "$tmp" << EOF
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = ${congestion}
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
net.ipv4.fib_multipath_hash_policy = 1
net.core.rmem_max = 67108864
net.core.wmem_max = 67108864
net.core.rmem_default = 212992
net.core.wmem_default = 212992
net.core.netdev_max_backlog = 16384
net.core.netdev_budget = 600
net.core.netdev_budget_usecs = 8000
net.core.somaxconn = 16384
net.ipv4.tcp_rmem = 4096 131072 33554432
net.ipv4.tcp_wmem = 4096 65536 33554432
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.udp_rmem_min = 16384
net.ipv4.udp_wmem_min = 16384
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
EOF
    chmod 0644 "$tmp"
    # Persist only keys this kernel provides (IPv6 may be disabled).
    while IFS='=' read -r key value; do
        key="${key// /}"
        [[ -n "$key" ]] || continue
        if ! sysctl -n "$key" >/dev/null 2>&1; then
            log "unsupported key skipped: $key"
            continue
        fi
        printf '%s =%s\n' "$key" "$value"
    done < "$tmp" > "${tmp}.supported"
    if [[ -f "$CT_SYSCTL" ]]; then cp -p "$CT_SYSCTL" "${CT_SYSCTL}.bak.$(date +%s)"; fi
    mv -f "${tmp}.supported" "$CT_SYSCTL"
    rm -f "$tmp"
    # Report permission/module failures; never apply unrelated administrator files.
    sysctl -q -p "$CT_SYSCTL" || errors=1
    [[ "$errors" -eq 0 ]] || die "some sysctl settings failed; inspect ${CT_SYSCTL}"
    log "applied ${CT_SYSCTL} (${congestion}; socket maximum 64 MiB, conservative defaults)"
}

cmd_doctor() {
    local m t
    for m in sit ipip ip_gre ip6_gre ip6_tunnel fou vxlan geneve l2tp_eth wireguard tun xfrm_user tcp_bbr; do
        if modprobe -n "${m}" >/dev/null 2>&1; then echo "ok    module ${m}"; else echo "miss  module ${m}"; fi
    done
    for t in ip iptables tc wg systemctl; do
        if command -v "${t}" >/dev/null 2>&1; then echo "ok    tool ${t}"; else echo "miss  tool ${t}"; fi
    done
    echo "info  ip_forward=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo ?)"
    echo "info  congestion=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo ?)"
}

case "${1:-}" in
    up|down)
        [[ "${2:-}" =~ ^[a-z0-9][a-z0-9-]{0,9}$ ]] || die "invalid tunnel name"
        exec 9>"/run/ctunnel-${2}.lock"
        flock -w 30 9 || die "tunnel operation already running"
        ;;
    optimize)
        exec 9>/run/ctunnel-optimize.lock
        flock -w 30 9 || die "optimization already running"
        ;;
esac

case "${1:-}" in
    up)       cmd_up "${2:?tunnel name required}" ;;
    down)     cmd_down "${2:?tunnel name required}" ;;
    optimize) cmd_optimize ;;
    doctor)   cmd_doctor ;;
    *) echo "usage: ctunnel-kernel up|down <name> | optimize | doctor" >&2; exit 2 ;;
esac
