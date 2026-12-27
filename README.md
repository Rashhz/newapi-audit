# new-api 请求审计

给 [new-api](https://github.com/QuantumNous/new-api) 加一个轻量的请求审计：
记录每次请求的 **用户指令 / 模型回复 / 用量 / 费用 / 错误**，按用户和会话聚合，网页翻看。

**不改 new-api 源码，不建数据库，不装第三方包。**

```
new-api ──report 钩子──▶ viewer.py /ingest ──▶ data/YYYY-MM-DD.jsonl
                               │
                               └──▶ 网页（按用户×会话聚合、搜索、筛选）
                               └──▶ audit.log（tail -f 看实时流水）
```

## 组成

| 文件 | 作用 |
| --- | --- |
| `plugin.js` | new-api 请求插件（`report` 钩子），提取用户指令和模型最终回复 |
| `viewer.py` | 接收端：存 JSONL、聚合会话、提供网页界面，纯标准库 |
| `install-linux.sh` | Linux 一键安装（systemd + 用户 + 目录 + 自检） |
| `newapi-audit.service` | systemd 单元，含安全加固与资源上限 |

## 它长什么样

- **列表**：按「用户 × 会话」分组，每行显示区间、最近指令、最近回复、用量和费用
- **详情**：点开后按时间倒序列出这段会话的指令，每条指令下面挂它引发的所有请求；指令多时自动分页（默认每页 20 条，页头/页尾都能翻页）
- **记录**：点开单次请求看完整模型回复
- **开关**：详情页顶部可一键隐藏「没有模型回复」的请求条目（纯工具调用等）
- **重复请求提示**：同一条指令被重复提交多次时，在指令旁显示「有相同重复的 X 个请求」
- **搜索**：全文搜索，也支持按用户 / 模型 / 状态过滤

## 安装（Linux）

把仓库传到服务器，然后：

```bash
sudo bash install-linux.sh
```

脚本做的（幂等，可重复执行）：

1. 检查 `python3`（仅用标准库）
2. 建系统用户 `newapi-audit`
3. 安装到 `/opt/newapi-audit`，数据在 `/opt/newapi-audit/data`
4. 装 systemd 服务，`Restart=always`
5. 启动 + 健康检查

装完监听 `0.0.0.0:8899`（所有网卡），保留 7 天。安装时会让你设置查看器的登录用户名和密码，并生成一个推送令牌，都写进 `/etc/newapi-audit.env`（权限 600，systemd 通过 `EnvironmentFile` 读取）。

## 登录查看器

查看器**强制登录**：未登录访问首页会被 302 跳到 `/login`，所有 `/api/*` 返回 401；`/health` 未登录只返回 `{"ok": true}`，不泄露任何数据。

凭据放在 `/etc/newapi-audit.env`：

```bash
AUDIT_USER=admin
AUDIT_PASSWORD_HASH=pbkdf2_sha256$200000$<salt>$<hash>
AUDIT_TOKEN=<推送令牌>
```

生成/修改登录密码：

```bash
python3 /opt/newapi-audit/viewer.py --hash-password '你的新密码'
# 把输出的哈希替换进 /etc/newapi-audit.env 的 AUDIT_PASSWORD_HASH
sudo systemctl restart newapi-audit
```

- 密码用 **PBKDF2-HMAC-SHA256**（20 万次迭代）存哈希，不存明文；也可以用 `AUDIT_PASSWORD=明文`，启动时会转成哈希（不推荐写明文到文件）。
- 登录成功后签发**随机会话 Cookie**：`HttpOnly; SameSite=Lax; Max-Age=12h`，会话保存在内存里（重启服务即全部失效）。
- 同一 IP 连续失败 8 次会被暂时锁定（10 分钟）。
- `AUDIT_TOKEN` 只用于 `/ingest` 推送校验，**不能**用来登录查看器；登录 Cookie 也不能用于 `/ingest`。

> 也可以用 `--hash-password` 提前生成哈希，再手工写 env 文件；`install-linux.sh` 会自动引导设置。
> 服务启动时如果没有任何登录密码，会**拒绝启动**——避免为了图省事把审计数据裸奔。

## 在 new-api 里装插件

需要一个 **超级管理员** 账号。新版 new-api 把「装插件」和「配实例」分成了两个页面。

### 第一步：上传插件（插件页）

1. 登录 new-api 后台 → 左侧 **插件**（`Plugins`）
2. 顶部切到 **已安装**，点右上角 **上传插件**
3. 把本仓库的 `plugin.js` 拖进去（或点 **选择文件**）
4. 点 **上传**，成功后会看到 `请求审计`（key 为 `request-audit`）出现在列表里

> 插件是纯 JavaScript 单文件，不需要装任何依赖；
> 也可以在「上传插件」对话框里直接粘源码，或填一个可访问的 GitHub raw 地址导入。

### 第二步：添加请求处理实例（请求处理页）

1. 左侧 **请求处理**（`Request processing`）
2. 点右上角 **添加** → 在插件列表里选 **请求审计**
3. 按下面填写：

| 界面上的字段 | 填什么 |
| --- | --- |
| **名称** | 随意，比如 `请求审计` |
| **已启用** | 打开 |
| **用在哪里** | 选 **所有请求**（`All requests`）——这里没有「global」勾选框，就是新版界面 |
| **接收地址** | 同机：`http://127.0.0.1:8899/ingest`；容器里访问宿主机：`http://<网桥网关>:8899/ingest` |
| **访问令牌** | `/etc/newapi-audit.env` 里的 `AUDIT_TOKEN`（安装时会打印给你） |
| **采样比例** | 默认 `1`（全都记录） |
| **单条消息最大字符数** | 默认 `8000`，够用 |

4. 点 **保存**

> 想先试一下能不能通：在这个页面右上角有 **试运行**（`Dry run`），
> 里面的「一个简短的对话请求」就是本插件声明的样例；填上实例配置点运行即可。

### 第三步：确认开始有数据

发一次真实请求，然后：

```bash
tail -f /var/log/newapi-audit/audit.log     # 应该出现一行请求摘要
```

再打开 `http://<服务器IP>:8899/`，登录后应该能看到刚产生的会话。

### 没收到数据时查这几处

| 排查点 | 怎么查 |
| --- | --- |
| 插件有没有激活 | 「插件」页里 `请求审计` 必须是启用状态 |
| 实例有没有按顺序跑 | 「请求处理」页里队列从上到下执行；实例本身要 **已启用** |
| 地址对不对 | 在 new-api 容器里 `curl http://<网关>:8899/health`，应返回 `{"ok": true}` |
| 令牌对不对 | `/var/log/newapi-audit/audit.log` 里出现「推送被拒：令牌不匹配」说明两边不一致 |
| 服务在不在 | `systemctl status newapi-audit` |

> 旧版 new-api 的菜单在「系统设置 / 请求插件」里，操作类似：上传 `plugin.js` 后
> 新建实例，勾选 global，填接收地址和访问令牌。不同版本的界面文案可能略有出入，
> 以你能看到的字段为准。

## 插件记录什么

**只记录用户指令和模型最终回复**（有意不做全文留存）：

- `instructions[]`：本轮用户说的话（长对话里会带多条）
- `reply`：模型最终回复正文
- `reasoning`：推理内容（排障用，最多 2000 字）
- `toolOnly`：这一轮是否只调了工具、没有文字回复
- `usage` / `cost` / `error` / `model` / `path` / `user` / `token` / `startedAt` 等

截断时会保留原始长度和 SHA-256，便于核对原始内容。

> 插件只导出 `report` 钩子，属于请求处理插件，不影响转发链路。

## new-api 在 docker 里

容器里的 `127.0.0.1` 指向容器自己。两种办法：

**一、用宿主机网桥网关（推荐）**

```bash
docker network inspect <你的网络名> --format '{{range .IPAM.Config}}{{.Gateway}} {{end}}'
```

把查到的网关填进插件的接收地址，例如 `http://172.17.0.1:8899/ingest`。
服务监听 `0.0.0.0`，已经覆盖 docker 网桥地址，无需再指定 `--bind`。若只想监听本机/网桥，把 `--bind 0.0.0.0` 改回 `--bind auto` 即可。

**二、让 new-api 走宿主网络**：不推荐，会改动端口映射和服务发现。

### 推送令牌

`install-linux.sh` 已经生成好 `AUDIT_TOKEN` 写进 `/etc/newapi-audit.env`，并在安装结束时打印。手工换一个：

```bash
NEW_TOKEN=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
sudo sed -i "s|^AUDIT_TOKEN=.*|AUDIT_TOKEN=$NEW_TOKEN|" /etc/newapi-audit.env
sudo systemctl restart newapi-audit
```

插件配置里的「访问令牌」填同一个值。服务单元已经带 `EnvironmentFile=-/etc/newapi-audit.env`，不用再建 drop-in。

## 日常查看

```bash
tail -f /var/log/newapi-audit/audit.log       # 实时流水
```

网页：浏览器打开 `http://<服务器IP>:8899/`，用 `/etc/newapi-audit.env` 里 `AUDIT_USER` 的用户名和安装时设的密码登录。

因为服务监听 `0.0.0.0`，内网可以直接访问；仍建议在防火墙层面限制来源，或走 SSH 隧道：

```bash
ssh -L 8899:127.0.0.1:8899 you@server
```

## 数据与保留

- `/opt/newapi-audit/data/YYYY-MM-DD.jsonl`，一天一个文件，一行一条 JSON
- **保留 7 天**（`--keep-days` 可调），过期自动清理
- 清理双保险：每次写入时检查 + 每小时后台检查
- 立刻清空：`sudo rm /opt/newapi-audit/data/*.jsonl`

## 边界与注意事项

1. **会丢记录。** `report` 是异步旁路，队列上限 256 条 / 64 MiB，超了丢弃；
   服务重启期间到达的记录也丢。**不能当合规审计证据链。**
2. **没有客户端 IP。** 宿主给的记录不含 IP / 请求头 / 渠道密钥。
   要 IP 用 new-api 自带的用量日志，两边靠 `requestId` 对上。
3. **单条消息默认截到 8000 字符**（实例配置里可调）。
4. **内容是敏感数据。** data 目录权限 750，但要评估共享服务器的风险。
5. 会话归并按「同用户 + 同 token + 指令前缀 + 2 小时间隔」聚合，是启发式的。

> 详情分页：`/api/user?...&page=1&per_page=20`，返回里带 `totalGroups / groupPage / groupPages / groupsPerPage`，`page=0` 表示不分页（兼容旧调用）。

## 健康检查与手动灌数据

```bash
curl http://127.0.0.1:8899/health

curl -X POST http://127.0.0.1:8899/ingest \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"test-1","model":"deepseek-chat","user":{"id":1,"username":"me"},
       "startedAt":'$(date +%s000)',"durationMs":100,
       "instructions":["你好"],"reply":"你好！有什么可以帮你？",
       "usage":{"promptTokens":5,"completionTokens":10},"cost":{"quota":5,"usd":0.00001}}'
```

## 卸载

```bash
sudo systemctl disable --now newapi-audit
sudo rm -rf /opt/newapi-audit /var/log/newapi-audit /etc/systemd/system/newapi-audit.service
sudo userdel newapi-audit
```

## 许可

MIT
