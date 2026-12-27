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

# ---- 登录凭据与环境文件 ----
# viewer 强制登录：没有 AUDIT_PASSWORD_HASH 会拒绝启动。
# 已有 /etc/newapi-audit.env 时保留用户改过的内容，只补齐缺失项。
ENV_FILE=/etc/newapi-audit.env
if [[ -f "$ENV_FILE" ]] && grep -q '^AUDIT_PASSWORD_HASH=' "$ENV_FILE"; then
  say "检测到已有的 $ENV_FILE（含登录密码哈希），保留不动"
else
  say "生成查看器登录凭据"
  [[ -t 0 ]] || die "需要交互式终端来设置登录密码；或手动在 $ENV_FILE 写入 AUDIT_USER / AUDIT_PASSWORD_HASH"
  read -r -p "  登录用户名 [admin]: " AUDIT_USER_INPUT
  AUDIT_USER_INPUT=${AUDIT_USER_INPUT:-admin}
  while true; do
    read -r -s -p "  登录密码（至少 8 位）: " AUDIT_PASSWORD_INPUT; echo
    [[ ${#AUDIT_PASSWORD_INPUT} -ge 8 ]] || { echo "  密码太短，重试"; continue; }
    read -r -s -p "  再输一次: " AUDIT_PASSWORD_AGAIN; echo
    [[ "$AUDIT_PASSWORD_INPUT" == "$AUDIT_PASSWORD_AGAIN" ]] && break
    echo "  两次不一致，重试"
  done
  HASH=$(python3 "$APP_DIR/viewer.py" --hash-password "$AUDIT_PASSWORD_INPUT")
  unset AUDIT_PASSWORD_INPUT AUDIT_PASSWORD_AGAIN
  touch "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  if ! grep -q '^AUDIT_USER=' "$ENV_FILE"; then
    echo "AUDIT_USER=$AUDIT_USER_INPUT" >> "$ENV_FILE"
  fi
  if ! grep -q '^AUDIT_PASSWORD_HASH=' "$ENV_FILE"; then
    echo "AUDIT_PASSWORD_HASH=$HASH" >> "$ENV_FILE"
  fi
  say "已写入 $ENV_FILE（权限 600）"
fi

# 推送令牌：跨容器/跨网络推送时建议启用；没有就补一个随机值
if grep -q '^AUDIT_TOKEN=' "$ENV_FILE" 2>/dev/null; then
  say "已有 AUDIT_TOKEN，保留不动"
  PUSH_TOKEN=$(grep '^AUDIT_TOKEN=' "$ENV_FILE" | head -1 | cut -d= -f2-)
else
  PUSH_TOKEN=$(head -c 24 /dev/urandom | base64 | tr -d '/+=' | tr -d '\n')
  echo "AUDIT_TOKEN=$PUSH_TOKEN" >> "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  say "已生成推送令牌并写入 $ENV_FILE"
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
echo "  1) 左侧「插件」→ 已安装 → 右上角「上传插件」→ 选 plugin.js → 上传"
echo "  2) 左侧「请求处理」→ 右上角「添加」→ 选「请求审计」"
echo "     用在哪里选「所有请求」，接收地址和访问令牌填下面这两项"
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

  本服务监听 0.0.0.0:$PORT（所有网卡）。
  查看器已强制登录：打开 http://<服务器IP>:$PORT/ 会先跳转到登录页，
  用刚才设置的用户名/密码登录后才能看到记录。
  推送接口 /ingest 用下面的推送令牌校验，与登录密码无关。
EOF

echo
echo "────────────────────────────────────────────"
echo "把下面两样填进插件实例配置："
echo "  接收地址 : http://${DOCKER_GW:-<服务器IP>}:$PORT/ingest"
if [[ -n "$PUSH_TOKEN" ]]; then
  echo "  访问令牌 : $PUSH_TOKEN"
fi
echo
echo "登录查看器：http://<服务器IP>:$PORT/   （用户名见 $ENV_FILE 的 AUDIT_USER）"
echo "当前监听地址："
if command -v ss >/dev/null 2>&1; then
  ss -lntp 2>/dev/null | grep ":$PORT " | sed 's/^/  /' || true
fi
echo "────────────────────────────────────────────"
