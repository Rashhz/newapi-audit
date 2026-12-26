#!/bin/bash
# 在 new-api 所在的 Linux 服务器上安装审计收集端。
# 用法：sudo bash install-linux.sh
#
# 幂等：重复执行只会覆盖程序文件，不会清掉已有数据。
set -euo pipefail

APP_DIR=/opt/newapi-audit
LOG_DIR=/var/log/newapi-audit
SERVICE_USER=newapi-audit
PORT=8899

say() { printf '\033[36m==>\033[0m %s\n' "$*"; }
die() { printf '\033[31m错误:\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "请用 root 或 sudo 运行"
command -v python3 >/dev/null || die "没找到 python3，请先安装：apt install python3 或 yum install python3"

PYVER=$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')
say "python3 版本 $PYVER"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' \
  || die "需要 Python 3.6 以上（仅用标准库，不需要装任何包）"

# ---- 用户 ----
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  say "创建系统用户 $SERVICE_USER"
  useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER" 2>/dev/null \
    || useradd --system --no-create-home --shell /sbin/nologin "$SERVICE_USER"
else
  say "用户 $SERVICE_USER 已存在"
fi

# ---- 目录 ----
say "准备目录"
mkdir -p "$APP_DIR/data" "$LOG_DIR"

# ---- 程序文件 ----
[[ -f "$(dirname "$0")/viewer.py" ]] || die "找不到 viewer.py，请在解压后的目录里运行本脚本"
say "安装 viewer.py"
install -m 0755 "$(dirname "$0")/viewer.py" "$APP_DIR/viewer.py"

chown -R "$SERVICE_USER:$SERVICE_USER" "$APP_DIR" "$LOG_DIR"
chmod 750 "$APP_DIR" "$LOG_DIR"
chmod 750 "$APP_DIR/data"

# ---- 可选：设置访问令牌 ----
if [[ -f /etc/newapi-audit.env ]] && grep -q AUDIT_TOKEN /etc/newapi-audit.env; then
  say "检测到已有的 /etc/newapi-audit.env，保留不动"
  NEED_TOKEN=0
else
  NEED_TOKEN=1
fi

# ---- systemd ----
if command -v systemctl >/dev/null 2>&1; then
  [[ -f "$(dirname "$0")/newapi-audit.service" ]] || die "找不到 newapi-audit.service"
  say "安装 systemd 服务"
  install -m 0644 "$(dirname "$0")/newapi-audit.service" /etc/systemd/system/newapi-audit.service
  systemctl daemon-reload
  systemctl enable newapi-audit >/dev/null
  systemctl restart newapi-audit
  sleep 1.5

  if systemctl is-active --quiet newapi-audit; then
    say "服务已启动"
  else
    echo
    echo "服务启动失败，最近的日志："
    journalctl -u newapi-audit -n 30 --no-pager
    die "请检查上面的报错"
  fi
else
  say "没有 systemd，跳过服务安装（可用 nohup 或 supervisor 自行管理）"
fi

# ---- 自检 ----
say "健康检查"
if command -v curl >/dev/null 2>&1; then
  if curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then
    say "服务响应正常：http://127.0.0.1:$PORT/health"
  else
    die "端口 $PORT 没有响应，查看 journalctl -u newapi-audit"
  fi
fi

# ---- 探测 docker，给出准确的接收地址 ----
DOCKER_GW=""
NET=""
if command -v docker >/dev/null 2>&1; then
  if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx new-api; then
    # 先拿到容器所在网络名
    NET=$(docker inspect new-api \
      --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' \
      2>/dev/null | awk '{print $1}')
    # 再从网络本身读网关：network inspect 输出是干净 JSON，不必嵌套模板
    if [[ -n "$NET" ]]; then
      DOCKER_GW=$(docker network inspect "$NET" \
        --format '{{range .IPAM.Config}}{{.Gateway}} {{end}}' \
        2>/dev/null | awk '{print $1}')
    fi
  fi
fi

{
echo
echo "────────────────────────────────────────────"
echo "安装完成。"
echo
echo "  数据目录 : $APP_DIR/data （一天一个 .jsonl，保留 7 天）"
echo "  运维日志 : $LOG_DIR/audit.log"
echo "  服务状态 : systemctl status newapi-audit"
echo "  实时看日志: journalctl -u newapi-audit -f"
echo "  或       : tail -f $LOG_DIR/audit.log"
echo
echo "接下来在 new-api 后台装插件："
echo "  插件 → Request processing → 上传 plugin.js"
echo "  请求插件设置 → 新增实例 → 勾 global"
} 

if [[ -n "$DOCKER_GW" ]]; then
  cat <<EOF
  接收地址填：http://$DOCKER_GW:$PORT/ingest
             （检测到 new-api 跑在 docker 网络 $NET 里，
               网关 $DOCKER_GW 是容器能访问到宿主机的地址）
EOF
else
  cat <<EOF
  接收地址填：http://127.0.0.1:$PORT/ingest
EOF
  if command -v docker >/dev/null 2>&1; then
    cat <<EOF

  ⚠ 没检测到运行中的 new-api 容器。如果它确实在 docker 里，
    装好后用这条命令查网关，把接收地址改成 http://<网关>:$PORT/ingest：

      docker inspect new-api --format '{{range \$k, \$v := .NetworkSettings.Networks}}{{\$k}} {{\$v.Gateway}}{{"\n"}}{{end}}'
EOF
  fi
fi

cat <<EOF

  本服务已设为 --bind auto：会同时监听回环和本机所有 docker 网桥，
  启动日志里能看到实际监听地址。
EOF

if [[ -n "$DOCKER_GW" ]]; then
  cat <<EOF

⚠ 跨容器推送 prompt 内容，建议加令牌（可选但推荐）：
  echo "AUDIT_TOKEN=\$(head -c 24 /dev/urandom | base64 | tr -d '/+=')" | tee /etc/newapi-audit.env
  chmod 600 /etc/newapi-audit.env
  mkdir -p /etc/systemd/system/newapi-audit.service.d
  printf '[Service]\nEnvironmentFile=/etc/newapi-audit.env\n' \
    > /etc/systemd/system/newapi-audit.service.d/token.conf
  systemctl daemon-reload && systemctl restart newapi-audit
  # 然后插件配置里的「访问令牌」填同一个值
EOF
fi
