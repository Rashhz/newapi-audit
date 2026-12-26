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
| `selftest.mjs` / `selftest2.mjs` | 插件离线自测 |
| `test_preview.py` | viewer 摘要提取回归测试 |

## 它长什么样

- **列表**：按「用户 × 会话」分组，每行显示区间、最近指令、最近回复、用量和费用
- **详情**：点开后按时间倒序列出这段会话的所有指令，每条指令下面挂它引发的所有请求
- **记录**：点开单次请求看完整模型回复
- **开关**：详情页顶部可一键隐藏「没有模型回复」的请求条目（纯工具调用等）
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

装完默认监听 `127.0.0.1:8899` 和本机 docker 网桥网关（`--bind auto`），保留 7 天。

## 在 new-api 里装插件

1. 后台 → **插件** → **Request processing** → 上传 `plugin.js`
2. **请求插件设置** → 新增实例：
   - 插件选 `request-audit`
   - 勾 **global**
   - **接收地址**：同机填 `http://127.0.0.1:8899/ingest`；
     容器里访问宿主机填 `http://<网桥网关>:8899/ingest`
   - 访问令牌：同机回环可留空；跨网络建议设置
   - 采样比例、单条消息最大字符数：默认即可（1 / 8000）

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
`viewer.py --bind auto` 会自动探测本机的 docker 网桥并监听，无需手动指定。

**二、让 new-api 走宿主网络**：不推荐，会改动端口映射和服务发现。

### 跨容器传输建议加令牌

```bash
echo "AUDIT_TOKEN=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')" | sudo tee /etc/newapi-audit.env
sudo chmod 600 /etc/newapi-audit.env
sudo mkdir -p /etc/systemd/system/newapi-audit.service.d
printf '[Service]\nEnvironmentFile=/etc/newapi-audit.env\n' | \
  sudo tee /etc/systemd/system/newapi-audit.service.d/token.conf
sudo systemctl daemon-reload && sudo systemctl restart newapi-audit
```

插件配置里的「访问令牌」填同一个值。

## 日常查看

```bash
tail -f /var/log/newapi-audit/audit.log       # 实时流水
```

网页：本机浏览器打开 <http://127.0.0.1:8899/>；远程用 SSH 隧道：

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

## 自测

```bash
node selftest.mjs
node selftest2.mjs
python3 test_preview.py
```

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
