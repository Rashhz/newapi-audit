# new-api 请求审计

## 这个项目是干嘛的

给 [new-api](https://github.com/QuantumNous/new-api) 加一个**请求审计**：记录每次模型请求的
**用户指令、模型回复、用量、费用、错误**，然后按「用户 × 会话」聚合，在网页上翻看。

- 知道谁在什么时候问了什么、模型答了什么
- 每条指令下面挂着它引发的所有请求（时间、模型、耗时、费用）
- 同一条指令重复提交多次时，会在指令旁标出「有相同重复的 X 个请求」

**特点：不改 new-api 源码、不建数据库、不装第三方包**（`viewer.py` 只用 Python 标准库）。

```
new-api ──report 钩子──▶ viewer.py /ingest ──▶ data/YYYY-MM-DD.jsonl
                               │
                               ├─▶ 网页 http://<服务器>:8899/ （要登录）
                               └─▶ audit.log（tail -f 看实时流水）
```

### 仓库里有什么

| 文件 | 作用 |
| --- | --- |
| `plugin.js` | new-api 请求插件，挂 `report` 钩子，提取用户指令和模型最终回复 |
| `viewer.py` | 接收端：存 JSONL、聚合会话、提供网页界面 |
| `install-linux.sh` | 在服务器上一键安装查看器 |
| `newapi-audit.service` | systemd 单元（安全加固、自动重启、内存上限） |

### 页面长什么样

- **列表**：按「用户 × 会话」分组，显示时间区间、最近指令、最近回复、用量、费用
- **详情**：时间从新到旧列出这段会话的指令，每条指令下面挂它引发的请求；指令多时自动分页（每页 20 条）
- **记录**：点开单次请求看完整模型回复
- **开关**：详情页顶部可一键隐藏「没有模型回复」的请求条目
- **搜索**：全文搜索，也能按用户 / 模型 / 状态过滤

---

## 部署

部署就两步：**先在服务器上装好查看器（它负责接收和展示），再去 new-api 后台把插件装上并指过来。**
需要：一台跑着 new-api 的 Linux 服务器、一个 new-api 超级管理员账号。

### 第一步：在服务器上安装查看器

把仓库传到 new-api 所在的 Linux 服务器，然后执行：

```bash
sudo bash install-linux.sh
```

安装过程会让你设置**查看器登录密码**（至少 8 位），然后自动生成一个**推送令牌**。脚本还会做这些（幂等，可重复执行）：

1. 检查 `python3`（只用标准库）
2. 建系统用户 `newapi-audit`
3. 安装到 `/opt/newapi-audit`，数据放 `/opt/newapi-audit/data`
4. 装 systemd 服务（`Restart=always`），监听 `0.0.0.0:8899`
5. 启动 + 健康检查

**装完会打印出你需要的信息，记下来：**

```
接收地址 : http://<网桥网关或服务器IP>:8899/ingest
访问令牌 : <推送令牌>
登录查看器：http://<服务器IP>:8899/   （用户名见 /etc/newapi-audit.env 的 AUDIT_USER）
```

- 登录用户名在 `/etc/newapi-audit.env` 里（默认 `admin`），密码是你刚设的
- `AUDIT_TOKEN`（推送令牌）和登录密码是两回事，都写在 `/etc/newapi-audit.env` 里（权限 600）
- 安装脚本是幂等的：已有 `/etc/newapi-audit.env` 时不会覆盖你改过的内容

> 也可以不用 `--bind 0.0.0.0`：改 systemd 里的 `ExecStart` 为 `--bind auto` 或 `127.0.0.1`。

### 第二步：在 new-api 里装插件

用**超级管理员**账号登录 new-api 后台。新版 new-api 把「装插件」和「配实例」分成了两个页面。

#### 2.1 上传插件

1. 左侧 **插件**（`Plugins`）→ 顶部切到 **已安装**
2. 点右上角 **上传插件**
3. 把本仓库的 `plugin.js` 拖进去（或点 **选择文件**）
4. 点 **上传**

成功后列表里会出现 **请求审计**（key：`request-audit`）。

#### 2.2 添加请求处理实例

1. 左侧 **请求处理**（`Request processing`）
2. 点右上角 **添加** → 在列表里选 **请求审计**
3. 按下表填写：

| 字段 | 填什么 |
| --- | --- |
| **名称** | 随意，例如 `请求审计` |
| **已启用** | 打开 |
| **用在哪里** | 选 **所有请求**（`All requests`）。新版界面里没有「global」勾选框，就是这一项 |
| **接收地址** | 第一步打印的接收地址：同机填 `http://127.0.0.1:8899/ingest`；new-api 在 docker 里时填 `http://<网桥网关>:8899/ingest`（见下面「new-api 在 docker 里」） |
| **访问令牌** | 第一步打印的推送令牌（`/etc/newapi-audit.env` 里的 `AUDIT_TOKEN`） |
| **采样比例** | 默认 `1`（全部记录） |
| **单条消息最大字符数** | 默认 `8000`，够用 |

4. 点 **保存**

> 想先确认能通：请求处理页右上角有 **试运行**（`Dry run`）——里面的「一个简短的对话请求」就是本插件声明的样例，填上接收地址和令牌运行一下即可。

### 第三步：确认开始有数据

发一次真实请求，然后看实时日志：

```bash
tail -f /var/log/newapi-audit/audit.log
```

出现一行请求摘要就说明通了：

```
2026-12-27 17:04:20    admin    deepseek-flash      200   3.3s  685tk  $0.0103  你的指令摘要…
```

然后打开 `http://<服务器IP>:8899/`，用你设的用户名和密码登录，就能看到刚产生的会话。

---

## 常见问题

### 没收到数据，怎么查

| 排查点 | 怎么查 |
| --- | --- |
| 插件是否启用 | 「插件」页里 **请求审计** 必须是启用状态 |
| 实例是否启用 | 「请求处理」页里该实例要 **已启用**，且「用在哪里」包含当前请求 |
| 地址对不对 | 在 new-api 容器里 `curl http://<网关>:8899/health`，应返回 `{"ok": true}` |
| 令牌对不对 | `/var/log/newapi-audit/audit.log` 里出现「推送被拒：令牌不匹配」说明两边 `AUDIT_TOKEN` 不一致 |
| 查看器在不在 | `systemctl status newapi-audit`（应当 active）；`curl http://127.0.0.1:8899/health` 通不通 |
| 端口占用 | `ss -lntp \| grep 8899` 看谁占了 |

### new-api 在 docker 里，接收地址怎么填

容器里的 `127.0.0.1` 指向容器自己，不是宿主机。用宿主机的 **docker 网桥网关**：

```bash
docker network inspect <new-api 所在的网络名> \
  --format '{{range .IPAM.Config}}{{.Gateway}} {{end}}'
```

把查到的网关填进「接收地址」，例如 `http://172.17.0.1:8899/ingest`。
查看器监听 `0.0.0.0`，已经覆盖 docker 网桥地址，不用再改 `--bind`。
安装脚本如果检测到运行中的 `new-api` 容器，会直接把正确的地址打印出来。

### 改查看器登录密码

```bash
HASH=$(python3 /opt/newapi-audit/viewer.py --hash-password '新密码')
sudo sed -i "s|^AUDIT_PASSWORD_HASH=.*|AUDIT_PASSWORD_HASH=$HASH|" /etc/newapi-audit.env
sudo systemctl restart newapi-audit
```

### 换一个推送令牌

```bash
NEW_TOKEN=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
sudo sed -i "s|^AUDIT_TOKEN=.*|AUDIT_TOKEN=$NEW_TOKEN|" /etc/newapi-audit.env
sudo systemctl restart newapi-audit
```

然后去 new-api 的「请求处理」页把实例里「访问令牌」改成同一个值并保存。

### 查看器的登录机制

- 未登录访问首页会跳到 `/login`，所有 `/api/*` 返回 401；`/health` 未登录只回 `{"ok": true}`
- 密码用 PBKDF2-HMAC-SHA256（20 万次迭代）存哈希，不存明文
- 登录后签发随机会话 Cookie（`HttpOnly; SameSite=Lax`，12 小时滑动过期）；会话存在内存里，**重启服务后需要重新登录**
- 同一 IP 连续输错 8 次锁定 10 分钟
- `AUDIT_TOKEN` 只用于 `/ingest` 推送，不能当登录密码；登录 Cookie 也不能用于推送

---

## 数据与保留

- 数据存在 `/opt/newapi-audit/data/YYYY-MM-DD.jsonl`，一天一个文件，一行一条 JSON
- **保留 7 天**（由 systemd 里 `--keep-days 7` 控制），过期文件自动清理
- 立刻清空：`sudo rm /opt/newapi-audit/data/*.jsonl`

## 插件记录什么

**只记录用户指令和模型最终回复**（有意不做全文留存）：

- `instructions[]`：本轮用户说的话（长对话里会带多条）
- `reply`：模型最终回复正文
- `reasoning`：推理内容（排障用，最多 2000 字）
- `toolOnly`：这一轮是否只调了工具、没有文字回复
- `usage` / `cost` / `error` / `model` / `path` / `user` / `token` / `startedAt` 等

内容被截断时会保留原始长度和 SHA-256，便于核对。插件只导出 `report` 钩子，属于请求处理插件，不影响转发链路。

## 边界与注意事项

1. **会丢记录**：`report` 是异步旁路，队列上限 256 条 / 64 MiB，超了丢弃；服务重启期间的记录也丢。**不能当合规审计证据链。**
2. **没有客户端 IP**：宿主给的记录不含 IP / 请求头 / 渠道密钥。要 IP 用 new-api 自带的用量日志，两边靠 `requestId` 对上。
3. **单条消息默认截到 8000 字符**（实例配置里可调）。
4. **内容是敏感数据**：`data` 目录权限 750；服务监听 `0.0.0.0`，内网可直接访问登录页，建议在防火墙层面限制来源。
5. 会话归并按「同用户 + 同 token + 指令前缀 + 2 小时间隔」聚合，是启发式的。

## 卸载

```bash
sudo systemctl disable --now newapi-audit
sudo rm -rf /opt/newapi-audit /var/log/newapi-audit /etc/newapi-audit.env
sudo rm -f /etc/systemd/system/newapi-audit.service
sudo systemctl daemon-reload
sudo userdel newapi-audit
```

然后在 new-api 的「请求处理」页删除该实例、「插件」页删除请求审计插件。

## 许可

MIT
