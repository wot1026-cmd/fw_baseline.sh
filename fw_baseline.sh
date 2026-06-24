#!/usr/bin/env bash
# =========================
# 独立防火墙基线重建脚本
# 从 sing-box.sh 的 setup_firewall_base() 抽取
# 用途：让已经在用但 policy 还是 ACCEPT 的机器对齐到完整基线
#       (policy DROP + INVALID过滤 + ICMP限速 + IPv6全DROP)
# 不会动 sing-box / hy2 / Argo 的任何配置文件
# =========================

export LANG=en_US.UTF-8
export DEBIAN_FRONTEND=noninteractive

red()    { echo -e "\e[1;91m$1\033[0m"; }
green()  { echo -e "\e[1;32m$1\033[0m"; }
yellow() { echo -e "\e[1;33m$1\033[0m"; }
skyblue(){ echo -e "\e[1;36m$1\033[0m"; }

command_exists() { command -v "$1" >/dev/null 2>&1; }

[[ $EUID -ne 0 ]] && { red "请在 root 用户下运行脚本"; exit 1; }

work_dir="/etc/sing-box"
conf_dir="${work_dir}/conf"

setup_firewall_base() {
    # ── 0. 前置检查 ──
    if ! command -v iptables &>/dev/null; then
        yellow "未检测到 iptables，正在安装…"
        apt-get update -y && apt-get install -y iptables 2>/dev/null || { red "iptables 安装失败，跳过防火墙配置"; return; }
    fi
    if command_exists ufw && ufw status | grep -q "Status: active"; then
        yellow "检测到 UFW 已启用，跳过 iptables 直接管理"
        return
    fi
    if [ "$(id -u)" -ne 0 ]; then
        yellow "警告：当前非 root，进程名将无法显示"
    fi

    # ── 1. 禁用 IPv6（内核层，使用 sysctl.d 覆盖云厂商配置）──
    if [ ! -f /etc/sysctl.d/99-disable-ipv6.conf ]; then
        yellow "检测到未禁用 IPv6，正在禁用…"
        cat > /etc/sysctl.d/99-disable-ipv6.conf << 'EOF'
# 禁用 IPv6（防火墙基线脚本添加）
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
net.ipv6.conf.lo.disable_ipv6 = 1
EOF
        sysctl --system &>/dev/null

        if [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null)" = "1" ]; then
            green "IPv6 已在内核层禁用"
        else
            yellow "警告：IPv6 禁用可能未生效，请检查 /etc/sysctl.d/ 下是否有冲突配置"
        fi

        # sshd 只监听 IPv4（reload 不断当前连接）
        if [ -f /etc/ssh/sshd_config ] && ! grep -q "^AddressFamily inet" /etc/ssh/sshd_config; then
            sed -i '/^AddressFamily/d' /etc/ssh/sshd_config
            echo "AddressFamily inet" >> /etc/ssh/sshd_config
            if sshd -t 2>/dev/null; then
                systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
                green "sshd 已设置为仅监听 IPv4（reload）"
            else
                yellow "sshd 配置测试失败，回滚 AddressFamily 设置"
                sed -i '/^AddressFamily inet/d' /etc/ssh/sshd_config
            fi
        fi
    fi

    # ── 2. IPv6 防火墙：直接全 DROP，无需维护具体规则 ──
    if command_exists ip6tables; then
        ip6tables -P INPUT ACCEPT 2>/dev/null || true
        ip6tables -F INPUT 2>/dev/null || true
        ip6tables -A INPUT -i lo -j ACCEPT 2>/dev/null || true
        ip6tables -A INPUT -j DROP 2>/dev/null || true
    fi

    # ── 3. 清空 IPv4 INPUT 链，重建 ──
    iptables -P INPUT ACCEPT 2>/dev/null || true
    iptables -F INPUT 2>/dev/null || true

    # ── 4. 放行 ESTABLISHED/RELATED ──
    iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true

    # ── 5. 丢弃 INVALID 包（防扫描/异常包）──
    iptables -A INPUT -m conntrack --ctstate INVALID -j DROP 2>/dev/null || true

    # ── 6. 放行 loopback ──
    iptables -A INPUT -i lo -j ACCEPT 2>/dev/null || true

    # ── 7. ICMP 限速（防 ping flood，正常 ping 不受影响）──
    iptables -A INPUT -p icmp --icmp-type echo-request \
        -m limit --limit 1/s --limit-burst 5 -j ACCEPT 2>/dev/null || true
    iptables -A INPUT -p icmp -j DROP 2>/dev/null || true

    # ── 8. 放行 SSH 端口（优先 sshd_config，兜底 ss 探测）──
    local ssh_port
    ssh_port=$(grep -E '^[[:space:]]*Port[[:space:]]+' /etc/ssh/sshd_config 2>/dev/null \
        | awk '{print $2}' | head -1)
    [ -z "$ssh_port" ] && ssh_port=$(ss -tlnpH 2>/dev/null \
        | awk '/sshd/{print $4}' | grep -oE '[0-9]+$' | sort -u | head -1)
    if [ -z "$ssh_port" ]; then
        ssh_port=22
        yellow "警告：未检测到 sshd 监听端口，默认放行 22"
    fi
    iptables -A INPUT -p tcp --dport "$ssh_port" -j ACCEPT 2>/dev/null || true
    yellow "已放行 SSH 端口: ${ssh_port}"

    # ── 9. 放行 hy2 端口（若检测到 sing-box 配置）──
    local hy2_port_reapply
    if [ -f "${conf_dir}/inbounds.json" ] && command_exists jq; then
        hy2_port_reapply=$(jq -r '.inbounds[] | select(.type=="hysteria2") | .listen_port' \
            "${conf_dir}/inbounds.json" 2>/dev/null)
        if [ -n "$hy2_port_reapply" ] && [ "$hy2_port_reapply" != "null" ]; then
            iptables -A INPUT -p udp --dport "$hy2_port_reapply" -j ACCEPT 2>/dev/null || true
            yellow "已放行 Hysteria2 端口: ${hy2_port_reapply}/udp"
        fi
    fi

    # ── 10. 扫描其他公网监听端口（只检测 IPv4）──
    local accepted4_tcp accepted4_udp
    accepted4_tcp=$(iptables -S INPUT 2>/dev/null \
        | grep ' -p tcp ' | grep -oE -- '--dport [0-9]+' | awk '{print $2}')
    accepted4_udp=$(iptables -S INPUT 2>/dev/null \
        | grep ' -p udp ' | grep -oE -- '--dport [0-9]+' | awk '{print $2}')

    local unknown_ports=()
    local addr port proto proc already dup_key is_dup existing
    while IFS= read -r line; do
        addr=$(echo "$line"  | awk '{print $5}')
        port=$(echo "$addr"  | grep -oE '[0-9]+$')
        proto=$(echo "$line" | awk '{print $1}' | sed 's/6$//')
        proc=$(echo "$line"  | grep -oE 'users:\(\("[^"]+' \
            | grep -oE '"[^"]+' | tr -d '"')

        echo "$addr" | grep -qE '^127\.|^\[::1\][:\[]?|^::1[:\[]' && continue
        echo "$addr" | grep -qE '^\[' && continue
        echo "$proc" | grep -qE '(cloudflared|argo)' && continue

        if [ -z "$port" ]; then
            yellow "  警告：无法解析端口，跳过：$line"
            continue
        fi

        already=false
        if [ "$proto" = "tcp" ]; then
            echo "$accepted4_tcp" | grep -qx "$port" && already=true
        elif [ "$proto" = "udp" ]; then
            echo "$accepted4_udp" | grep -qx "$port" && already=true
        fi
        [[ "$already" == true ]] && continue

        dup_key="${port}|${proto}"
        is_dup=false
        for existing in "${unknown_ports[@]}"; do
            [[ "$existing" == "${dup_key}|"* ]] && is_dup=true && break
        done
        [[ "$is_dup" == true ]] && continue

        unknown_ports+=("${port}|${proto}|${proc:-unknown}")
    done < <(ss -tlunpH 2>/dev/null)

    # ── 11. 逐一询问 ──
    local ports_to_allow=()
    if [ ${#unknown_ports[@]} -gt 0 ]; then
        echo ""
        yellow "检测到以下端口有进程监听但未在防火墙放行，逐一确认是否放行："
        for entry in "${unknown_ports[@]}"; do
            local p_port p_proto p_proc reply
            p_port=$(echo "$entry"  | cut -d'|' -f1)
            p_proto=$(echo "$entry" | cut -d'|' -f2)
            p_proc=$(echo "$entry"  | cut -d'|' -f3)
            echo ""
            skyblue "  端口：${p_port}/${p_proto}  进程：${p_proc}"
            printf "  是否放行？[Y/n] "
            read -r reply </dev/tty
            case "$reply" in
                [Nn]*) yellow "  跳过 ${p_port}/${p_proto}" ;;
                *)     ports_to_allow+=("${p_port}|${p_proto}") ;;
            esac
        done
    fi

    # ── 12. 追加放行 ──
    for entry in "${ports_to_allow[@]}"; do
        local p_port p_proto
        p_port=$(echo "$entry"  | cut -d'|' -f1)
        p_proto=$(echo "$entry" | cut -d'|' -f2)
        iptables -A INPUT -p "$p_proto" --dport "$p_port" -j ACCEPT 2>/dev/null || true
        green "  已放行 ${p_port}/${p_proto}"
    done

    # ── 13. DROP 兜底前给用户撤销窗口 ──
    echo ""
    yellow "5 秒后将启用 INPUT 链 DROP 兜底规则"
    yellow "如有异常请按 Ctrl+C 中止，然后执行："
    yellow "    iptables -P INPUT ACCEPT && iptables -F INPUT"
    sleep 5
    iptables -A INPUT -j DROP 2>/dev/null || true

    # ── 14. 设置默认策略为 DROP（更规范）──
    iptables -P INPUT DROP 2>/dev/null || true
    command_exists ip6tables && ip6tables -P INPUT DROP 2>/dev/null || true

    # ── 15. 持久化 ──
    mkdir -p /etc/iptables 2>/dev/null || true
    local tmp4 tmp6
    tmp4=$(mktemp 2>/dev/null)
    if [ -n "$tmp4" ] && iptables-save > "$tmp4" 2>/dev/null; then
        mv "$tmp4" /etc/iptables/rules.v4
    else
        rm -f "$tmp4"
        yellow "保存 rules.v4 失败"
    fi
    if command_exists ip6tables-save; then
        tmp6=$(mktemp 2>/dev/null)
        if [ -n "$tmp6" ] && ip6tables-save > "$tmp6" 2>/dev/null; then
            mv "$tmp6" /etc/iptables/rules.v6
        else
            rm -f "$tmp6"
            yellow "保存 rules.v6 失败"
        fi
    fi

    # ── 16. 持久化服务检查 ──
    if command -v systemctl &>/dev/null; then
        if ! systemctl is-enabled netfilter-persistent 2>/dev/null | grep -q enabled; then
            yellow "警告：重启后规则可能不会自动恢复"
            printf "是否现在安装 iptables-persistent？[y/N] "
            local ans_persist
            read -r -t 30 ans_persist </dev/tty || ans_persist="n"
            case "$ans_persist" in
                [Yy]*)
                    apt-get install -y iptables-persistent 2>/dev/null \
                        || yellow "自动安装失败，请手动安装 iptables-persistent"
                    ;;
                *)
                    yellow "跳过，建议手动安装 iptables-persistent"
                    ;;
            esac
        fi
    fi

    # ── 17. fail2ban 兼容 ──
    if command -v systemctl &>/dev/null && systemctl is-active fail2ban &>/dev/null; then
        yellow "检测到 fail2ban 正在运行，重新加载以恢复 jump 规则…"
        systemctl reload fail2ban 2>/dev/null || systemctl restart fail2ban 2>/dev/null || \
            yellow "fail2ban reload 失败，请手动执行 systemctl restart fail2ban"
    fi

    green "防火墙规则已配置完成"
}

echo ""
yellow "=== 防火墙基线重建脚本 ==="
yellow "将重建 INPUT 链为: policy DROP + ESTABLISHED放行 + INVALID丢弃 + ICMP限速 + 按需开端口"
yellow "不会修改 sing-box / hy2 / Argo 的任何配置文件"
echo ""
printf "确认开始？[y/N] "
read -r confirm
[[ "$confirm" != [yY] ]] && { yellow "已取消"; exit 0; }

setup_firewall_base

echo ""
green "完成。当前 INPUT 链规则："
iptables -L INPUT -n --line-numbers -v
