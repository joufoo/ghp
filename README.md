# ghrelay / ghp

借助「学术 DoH + 中转节点」访问 GitHub 的 Go 库与命令行工具。
设计目标是**傻瓜化**：默认什么都不用配，线路自己挑、坏了自己换。

和本机上那个内置代理的浏览器走的是同一条链路：

```
你的程序 ──► 学术 DoH (doh.scholar.edu.cn) ──► 拿到中转节点 IP 205.164.50.x
                                              │
                                              └─► 直接对该 IP 做 TLS（SNI 填 github.com）
                                                  中转用自签 CA "Scholar Verify" 冒充 github.com
                                                  回源取回真实内容
```

> **安全警告（务必读）**
>
> 这条链路的本质是**第三方对你做 HTTPS 中间人**。中转节点能看到你请求的完整明文，
> 包括 Cookie、Token、你提交的任何内容。因此本项目只适合**拉公开代码、读公开页面**：
>
> - 不要登录 GitHub 账号，不要用带 token 的私有仓库地址
> - 不要推送代码（`git push`），不要上传私有数据
> - 默认会**固定证书签发者**（`-issuer "Scholar Verify"`），签发者不匹配就拒绝连接，
>   这能挡住「别的中间人」，但**挡不住这个中间人**——它本来就是被信任的那个
> - `-insecure` 只是调试用，等于完全不校验证书

## 三条命令就够

```bash
ghp                                   # 开本地代理，默认 127.0.0.1:8899
ghp https://raw.githubusercontent.com/torvalds/linux/master/MAINTAINERS   # 直接下载
ghp clone octocat/Hello-World         # 直接克隆，git 参数原样透传
```

`ghp <URL>` 会自动把文件存成 URL 里的文件名，并打印实际走的线路和速度：

```
200 OK  cdn
已保存 MAINTAINERS  934.1 KB / 0.93s  (1002 KB/s)
```

其他入口：

```bash
ghp doctor            # 自检 + 各中转节点实测速度
ghp on / ghp off      # 一键开关 git 全局配置（让 git clone 直接走代理）
ghp git <git 参数>    # 用代理跑任意 git 命令
ghp env               # 只打印配置命令，不写配置
ghp dns [HOST...]     # 看 DoH 解析结果
ghp help-all          # 全部参数
```

## 自动做的事（不用你操心）

1. **节点自动选**：每个域名首次连接前，对 DoH 返回的候选节点并发做一次 64 KB 采样，
   最快的排前面；结果缓存 10 分钟并落盘（`%LocalAppData%\ghp\nodes.json`），
   下次运行直接复用。某节点连不上会被记下来，10 分钟内排到最后但仍作兜底。
2. **线路自动切**：raw 文件同时押注 jsDelivr 镜像和中转——镜像先出发，800ms 内没响应
   就把中转也拉起来，谁先给出可用响应就用谁，另一个取消。所以冷文件（镜像要回源）
   常常由中转赢，热文件由镜像赢。
3. **失败自动换**：镜像 404/403/5xx/超时 → 换中转；中转 429（出口 IP 共享，会被 GitHub
   限流）或 5xx → 换镜像。响应头 `X-Ghp-Source: cdn|relay` 标明实际走的哪条。
4. **证书自动校验**：只认签发者是 `Scholar Verify` 的证书，其他一律拒绝。

`ghp doctor` 的实测输出（2026-12-11，同一时刻）：

```
域名                               选中节点              TLS      耗时      证书签发者
github.com                       205.164.50.203    TLS 1.2  1.236s  CN=Scholar Root CA v1,...
codeload.github.com              205.164.50.203    TLS 1.2  288ms   ...
raw.githubusercontent.com        205.164.50.200    TLS 1.2  156ms   ...
gist.github.com                  205.164.50.201    TLS 1.2  807ms   ...
release-assets.githubusercontent.com 205.164.50.205 TLS 1.2  309ms  ...

5/5 个域名可用

raw 各节点实测（1MB 样本，含握手）：
  ★ 205.164.50.200       364 KB/s   握手 186ms
    205.164.50.208       299 KB/s   握手 132ms
    205.164.50.205       241 KB/s   握手 125ms

镜像 cdn 对比：200 OK  1079 KB/s（934.1 KB）
```

## git：不需要装任何证书

`ghp git` / `ghp clone` 会起一个**临时**本地代理，并用 `insteadOf` 把
`https://github.com/` 改写成 `http://127.0.0.1:port/github.com/`。git 全程走明文
本地 http，因此不涉及自签证书信任问题。

```bash
ghp clone octocat/Hello-World                 # 一次性
ghp clone --depth 1 octocat/Hello-World out   # git 参数原样透传
ghp git ls-remote https://github.com/git/git  # 任意 git 子命令
```

想让 `git clone` 永久可用（不用每次敲 `ghp`）：

```bash
ghp                                   # 一个窗口开着服务
ghp on                                # 另一个窗口：写入 git 全局配置
# 以后直接 git clone https://github.com/owner/repo
ghp off                               # 用完撤掉
```

## 下载 Release 资源

Release 是两跳：`github.com/.../releases/download/...` 先返回 302，跳到
`release-assets.githubusercontent.com`（带签名参数），真正的文件在第二跳。
302 的 `Location` 会被改写成白名单内域名的本地路径，所以跳转也不会跑出代理。

```bash
ghp https://github.com/BurntSushi/ripgrep/releases/download/14.1.1/ripgrep-14.1.1-x86_64-pc-windows-msvc.zip

# 或者先开服务，再用 curl
curl -L -O http://127.0.0.1:8899/github.com/BurntSushi/ripgrep/releases/download/14.1.1/ripgrep-14.1.1-x86_64-pc-windows-msvc.zip
```

实测：2,058,893 字节 zip，ZIP 校验 16 个条目，两跳都在日志里（.204 → .207）。

## raw 文件：谁快走谁

```
https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}
                    ↓
https://cdn.jsdelivr.net/gh/{owner}/{repo}@{ref}/{path}
```

同一个从未下载过的文件（`amdgpu_device.c`，190,207 字节）同一时刻四路对比：

| 路径 | 耗时 | 速度 |
|---|---|---|
| 直连 raw | 389s | ≈0.5 KB/s ❌ |
| 中转，默认节点 | 1.36s | 136 KB/s |
| 中转，锁定 205.164.50.207 | 0.27s | 676 KB/s |
| CDN 镜像 | 1.40s | 132 KB/s |

同一份 956 KB 文件连下两次（默认自动选路）：

| 第几次 | 线路 | 速度 |
|---|---|---|
| 第一次（镜像冷缓存） | cdn | 305 KB/s |
| 第二次 | cdn | 1002 KB/s |

结论：不追求手工调参——两条路都在，谁快谁上，失败自动换，用户只要看结果。

注意 jsDelivr 会缓存分支引用（约 12 小时），刚推上去的内容可能还是旧的；
要绝对最新就用 `@<commit>` 的地址，或者 `-cdn=` 强制走中转。

## 目录结构

```
ghrelay/
├── main.go                    CLI：默认 serve / 直接下载 / clone / doctor / on / off
├── go.mod                     零第三方依赖，只用标准库
└── internal/
    ├── doh/doh.go             DoH 解析器（RFC 8484 JSON 接口 + TTL 缓存）
    ├── relay/relay.go         核心：DoH 改道 + TLS 握手 + 证书签发者固定
    ├── relay/select.go        自动选点：并发测速、结果缓存、失败降级
    └── proxy/proxy.go         本地反向代理 + 镜像/中转竞速与互相兜底
```

## 编译

```bash
cd ghrelay
go build -o ghp.exe .
```

Windows 下已验证：Go 1.27 / Git 2.56。最低要求 Go 1.23（更早的工具链产出的
darwin 二进制缺少 `LC_UUID`，在 macOS 14.4+ 上会直接 `abort trap`）。

## 下载与版本

每个 tag（形如 `v0.1.0`）会自动触发 release 流水线，产出六个平台的包：

| 平台 | 文件 |
|---|---|
| Windows x64 / arm64 | `ghp_v0.1.0_windows_amd64.zip` / `_arm64.zip` |
| Linux x64 / arm64 | `ghp_v0.1.0_linux_amd64.tar.gz` / `_arm64.tar.gz` |
| macOS Intel / Apple Silicon | `ghp_v0.1.0_darwin_amd64.tar.gz` / `_arm64.tar.gz` |

另附 `sha256sums.txt`。安装就是解压后把 `ghp`（Windows 为 `ghp.exe`）放进 PATH：

```bash
ghp --version     # ghp v0.1.0
```

本地自己打版本号编译：

```bash
go build -ldflags "-s -w -X main.version=v0.1.0" -o ghp.exe .
```

发布新版本：

```bash
git tag v0.1.1 && git push origin v0.1.1
```

`ci.yml` 会在每次 push / PR 时跑 linux、windows、macOS 三平台的
`gofmt` / `go vet` / `go test` / `go build`。

## 作为库使用

```go
import (
    "ghrelay/internal/doh"
    "ghrelay/internal/relay"
)

d := relay.New(doh.New("https://doh.scholar.edu.cn/dns-query"))
d.Issuer = "Scholar Verify"                       // 证书签发者固定
d.Allowed = []string{"github.com", "*.githubusercontent.com"}
d.AutoSelect = true                               // 默认就是 true

client := d.Client()                              // 内部用自定义 DialTLSContext
resp, err := client.Get("https://github.com/octocat/Hello-World")
```

要点：

- `relay.Dialer.Transport()` 返回的 `*http.Transport` 会**忽略系统代理**（`Proxy: nil`），
  避免和本机 FlClash 之类争抢；
- `DialTLS` 拿到 `host:443` 后**不使用**其中解析出的 IP，而是换成 DoH 给的中转 IP，
  SNI 仍然是原域名；多个候选节点会依次尝试，失败自动换；
- `Dialer.NodeSpeed(ctx, host)` 可以单独拿到每个节点的实测速度，适合自己做面板；
- `verify()` 在握手后检查叶子证书：有效期 + 签发者关键字，失败立即断开；
- 想完全自己控制证书判断，可以设 `d.Insecure = true` 后自己读
  `conn.(*tls.Conn).ConnectionState()`。

## 参数（一般都用不到）

| 参数 | 说明 |
|---|---|
| `-addr` | `serve`/`on`/`off` 的本地地址，默认 `127.0.0.1:8899` |
| `-cdn` | raw 的镜像前缀，默认 `https://cdn.jsdelivr.net/gh`；`-cdn=` 关闭镜像 |
| `-ip` | 固定某个域名走某个节点，如 `-ip raw.githubusercontent.com=205.164.50.207` |
| `-noauto` | 关闭自动选点，按 DoH 返回顺序试 |
| `-doh` | DoH 端点，逗号分隔 |
| `-allow` | 白名单域名，逗号分隔，支持 `*.example.com` |
| `-issuer` | 必须匹配的证书签发者关键字，默认 `Scholar Verify` |
| `-insecure` | 跳过签发者校验（危险） |
| `-timeout` | 建连/握手超时，默认 12s |
| `-o` | 下载保存路径 |
| `-H` | 追加请求头，可重复 |
| `-v` | 打印每次拨号与选点细节 |

## 已知局限

- **只读友好**：GET/HEAD 与 git 的 fetch 流程可用；`git push`、需要登录态的接口大概率失败，
  也不建议尝试。
- **中转会被 GitHub 限流**：节点出口 IP 是共享的，集中下载时会返回
  `429 Too Many Requests`（实测遇到过）。这时会自动切镜像；镜像不通就等一会儿再试。
- **`api.github.com` / `objects.githubusercontent.com` 无解析**：学术 DoH 对它们返回 NXDOMAIN。
  早期 Release 资源跳的是 `objects.githubusercontent.com`，那类老链接拉不动；
  现在的资源都跳 `release-assets.githubusercontent.com`，可用。
- **跨域跳转要在白名单里**：`Location` 指向白名单外域名时不会被改写，客户端会自己
  去连那个域名（通常失败），所以新增下载源时要同步加 `-allow`。
- **HTTP/2 关掉了**：中转只支持 HTTP/1.1，所以 `ForceAttemptHTTP2=false`。
- **无法代理非白名单域名**：`example.com` 一律 403，这是故意的，避免变成通用翻墙工具。
- **CDN 镜像的边界**：只对 `raw.githubusercontent.com` 的普通 GET/HEAD 生效（带 `Range`
  的请求直接走中转）；jsDelivr 单文件上限 20 MB，超了会 404 并自动回退；只支持公开仓库；
  分支引用有约 12 小时缓存。

## 故障排查

| 现象 | 原因 |
|---|---|
| `doh 解析 xxx 失败: DNS rcode 3` | 该域名在学术 DNS 里没有记录 |
| `证书签发者不匹配` | 中转换了 CA，需要更新 `-issuer`；或你连到了别的中间人 |
| `429 Too Many Requests` | 中转共享出口被 GitHub 限流，换镜像或稍后再试 |
| `所有中转节点都连不上` | 节点全挂或本机网络变了，`ghp doctor` 看细节 |
| git 卡住不动 | 中转对大仓库限速，试试 `--depth 1` 或换 `codeload` 的 tarball |

## 测试

```bash
go test ./...
```

覆盖 DoH 解析（CNAME 过滤、TTL 缓存、端点回退、NXDOMAIN）、路径映射、白名单拦截、
`Location` 改写、`Set-Cookie` 处理、镜像映射、镜像优先与回退、镜像/中转竞速、
429 双向切换。
