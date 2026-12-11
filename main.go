// ghp 是一个借助学术 DoH + 中转节点访问 GitHub 的小工具。
//
// 默认行为尽量不需要参数：
//   - 直接 `ghp` 就开本地代理，raw 文件自动在镜像/中转之间挑快的
//   - `ghp <url>` 直接下载，自动命名文件、自动选路
//   - `ghp clone <repo>` 直接克隆，git 参数原样透传
//   - `ghp doctor` 自检并列出各中转节点实测速度
//
// 注意：中转节点会解密 HTTPS 流量，只适合拉公开代码，别登账号。
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"sort"
	"strings"
	"time"

	"ghrelay/internal/doh"
	"ghrelay/internal/proxy"
	"ghrelay/internal/relay"
)

const defaultAllow = "github.com,codeload.github.com,raw.githubusercontent.com,gist.github.com,release-assets.githubusercontent.com"

// defaultCDN 是 raw 文件的镜像前缀，带正规证书、不需要中转解密。
const defaultCDN = "https://cdn.jsdelivr.net/gh"

const defaultAddr = "127.0.0.1:8899"

// version 由发布流水线用 -ldflags "-X main.version=vX.Y.Z" 注入。
var version = "dev"

const banner = `ghp - 通过学术 DoH 中转访问 GitHub

警告：中转节点会用自签 CA 冒充目标站点，你的 HTTPS 内容对它是明文可见的。
     只用来拉公开仓库/文件，不要登录账号、不要传私有代码。`

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		cmdServe(nil)
		return
	}
	switch args[0] {
	case "serve", "s":
		cmdServe(args[1:])
	case "clone":
		cmdClone(args[1:])
	case "git":
		cmdGit(args[1:])
	case "doctor", "check":
		cmdDoctor(args[1:])
	case "dns":
		cmdDNS(args[1:])
	case "env":
		cmdEnv(args[1:])
	case "on":
		cmdOn(args[1:])
	case "off":
		cmdOff(args[1:])
	case "fetch", "get", "download":
		cmdDownload(args[1:])
	case "-h", "--help", "help":
		usage()
	case "-V", "--version", "version":
		fmt.Printf("ghp %s\n", version)
	case "-all", "help-all":
		usageAll()
	default:
		for _, a := range args {
			if looksLikeURL(a) {
				cmdDownload(args)
				return
			}
		}
		if strings.HasPrefix(args[0], "-") {
			usage()
			os.Exit(2)
		}
		cmdClone(args) // 裸仓库名，例如 ghp octocat/Hello-World
	}
}

func looksLikeURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

func usage() {
	fmt.Fprintln(os.Stderr, banner)
	fmt.Fprint(os.Stderr, `
最常用的三条：
  ghp                          开本地代理（默认 127.0.0.1:8899）
  ghp <URL>                    直接下载，自动选最快线路
  ghp clone <owner/repo>       克隆，git 参数原样透传，如 ghp clone --depth 1 octocat/Hello-World

其他：
  ghp doctor                   自检 + 列出各中转节点实测速度
  ghp on / off                 一键开关 git 全局配置（让 git 走本地代理）
  ghp git <git 参数>           用代理跑任意 git 命令
  ghp env                      只打印配置命令，不写配置
  ghp dns [HOST...]            看 DoH 解析结果
  ghp help-all                 全部参数（一般用不到）
`)
}

func usageAll() {
	usage()
	fmt.Fprint(os.Stderr, `
高级参数（都有自动默认值，通常不用管）：
  -addr      本地监听地址（默认 127.0.0.1:8899）
  -cdn       raw 的镜像前缀，默认 jsDelivr；置空禁用镜像
  -ip        固定某域名走某节点，如 -ip raw.githubusercontent.com=205.164.50.207
  -doh       DoH 端点，逗号分隔
  -allow     允许的域名，逗号分隔
  -issuer    证书签发者关键字（默认 "Scholar Verify"）
  -timeout   建连超时（默认 12s）
  -noauto    关闭自动选点，按 DoH 返回顺序试
  -o         下载保存路径（ghp <URL> -o 文件名）
  -v         打印拨号细节

示例：
  ghp https://raw.githubusercontent.com/torvalds/linux/master/README
  ghp serve -addr 127.0.0.1:9000
  ghp doctor raw.githubusercontent.com
`)
}

type common struct {
	doh      string
	issuer   string
	insecure bool
	allow    string
	ips      string
	cdn      string
	timeout  time.Duration
	verbose  bool
	noAuto   bool
}

func (c *common) register(fs *flag.FlagSet) {
	fs.StringVar(&c.doh, "doh", "https://doh.scholar.edu.cn/dns-query", "DoH 端点，逗号分隔")
	fs.StringVar(&c.issuer, "issuer", "Scholar Verify", "要求的证书签发者关键字")
	fs.BoolVar(&c.insecure, "insecure", false, "不校验证书签发者")
	fs.StringVar(&c.allow, "allow", defaultAllow, "允许的域名，逗号分隔")
	fs.StringVar(&c.ips, "ip", "", "静态映射 host=ip，逗号分隔")
	fs.StringVar(&c.cdn, "cdn", defaultCDN, "raw 的 CDN 镜像前缀，置空禁用")
	fs.DurationVar(&c.timeout, "timeout", 12*time.Second, "建连超时")
	fs.BoolVar(&c.verbose, "v", false, "打印拨号细节")
	fs.BoolVar(&c.noAuto, "noauto", false, "关闭自动选点")
}

func (c *common) dialer() *relay.Dialer {
	d := relay.New(doh.New(splitList(c.doh)...))
	d.Issuer = c.issuer
	d.Insecure = c.insecure
	d.Allowed = splitList(c.allow)
	d.Timeout = c.timeout
	d.HandshakeTimeout = c.timeout
	d.AutoSelect = !c.noAuto
	d.Static = map[string]net.IP{}
	for _, item := range splitList(c.ips) {
		host, ipStr, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		if ip := net.ParseIP(strings.TrimSpace(ipStr)); ip != nil {
			d.Static[strings.ToLower(strings.TrimSpace(host))] = ip
		}
	}
	if c.verbose {
		d.Logf = func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, "  [dial] "+format+"\n", args...)
		}
	}
	return d
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// nextVal 取出某个带值参数的取值，支持 "-flag value" 与 "-flag=value" 两种写法。
func nextVal(args []string, i *int, name, val string, hasVal bool) (string, error) {
	if hasVal {
		return val, nil
	}
	if *i+1 >= len(args) {
		return "", fmt.Errorf("%s 缺少参数值", name)
	}
	*i++
	return args[*i], nil
}

// parseCommon 手工扫描参数：只认本工具自己的开关，其余原样留给下游（如 git）。
// 这样 `ghp clone --depth 1 owner/repo` 里的 --depth 不会被当成本工具的参数。
func parseCommon(args []string, addr *string) (*common, []string, error) {
	c := &common{
		doh:     "https://doh.scholar.edu.cn/dns-query",
		issuer:  "Scholar Verify",
		allow:   defaultAllow,
		cdn:     defaultCDN,
		timeout: 12 * time.Second,
	}
	var rest []string

	for i := 0; i < len(args); i++ {
		a := args[i]
		name, val, hasVal := a, "", false
		if strings.HasPrefix(a, "-") {
			if k, v, ok := strings.Cut(a, "="); ok {
				name, val, hasVal = k, v, true
			}
		}

		switch name {
		case "-doh", "-issuer", "-allow", "-ip", "-timeout", "-addr", "-cdn":
			v, err := nextVal(args, &i, name, val, hasVal)
			if err != nil {
				return nil, nil, err
			}
			switch name {
			case "-doh":
				c.doh = v
			case "-issuer":
				c.issuer = v
			case "-allow":
				c.allow = v
			case "-ip":
				c.ips = v
			case "-cdn":
				c.cdn = v
			case "-timeout":
				d, err := time.ParseDuration(v)
				if err != nil {
					return nil, nil, fmt.Errorf("-timeout: %w", err)
				}
				c.timeout = d
			case "-addr":
				if addr != nil {
					*addr = v
				}
			}
		case "-insecure":
			c.insecure = true
		case "-v":
			c.verbose = true
		case "-noauto":
			c.noAuto = true
		case "--":
			rest = append(rest, args[i+1:]...)
			return c, rest, nil
		default:
			rest = append(rest, a)
		}
	}
	return c, rest, nil
}

func findRepo(args []string) int {
	for i, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if strings.Contains(a, "://") || strings.HasPrefix(a, "git@") || strings.Contains(a, "/") {
			return i
		}
	}
	return -1
}

// ---------------- serve ----------------

func cmdServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", defaultAddr, "监听地址")
	c := &common{}
	c.register(fs)
	_ = fs.Parse(args)

	d := c.dialer()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	srv := proxy.New(*addr, d)
	srv.CDNBase = c.cdn

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fatal("监听 %s 失败: %v", *addr, err)
	}

	fmt.Println(banner)
	fmt.Printf("\n本地代理： http://%s   （Ctrl+C 退出）\n\n", *addr)
	fmt.Println("git 走代理（任一方式）：")
	fmt.Printf("  一次性：  ghp on\n")
	fmt.Printf("  临时用：  ghp git clone https://github.com/owner/repo\n")
	fmt.Printf("  手动配：  curl http://%s/github.com/octocat/Hello-World\n\n", *addr)
	fmt.Println("raw 文件会自动在镜像和中转之间挑快的，失败自动换线路。")

	if err := srv.Serve(ctx, ln); err != nil {
		fmt.Fprintln(os.Stderr, "服务退出:", err)
		os.Exit(1)
	}
}

// ---------------- download ----------------

type headerList []string

func (h *headerList) String() string { return strings.Join(*h, "; ") }
func (h *headerList) Set(v string) error {
	*h = append(*h, v)
	return nil
}

// localServer 起一个临时本地代理，让 CLI 场景和 serve 走完全相同的选路逻辑。
func localServer(c *common, d *relay.Dialer) (string, func()) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fatal("本地监听失败: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := proxy.New(ln.Addr().String(), d)
	s.CDNBase = c.cdn
	s.Logger = nil
	go func() { _ = s.Serve(ctx, ln) }()
	return ln.Addr().String(), cancel
}

func cmdDownload(args []string) {
	fs := flag.NewFlagSet("download", flag.ExitOnError)
	out := fs.String("o", "", "保存路径")
	method := fs.String("X", http.MethodGet, "HTTP 方法")
	include := fs.Bool("i", false, "打印响应头")
	data := fs.String("d", "", "请求体")
	var headers headerList
	fs.Var(&headers, "H", "请求头，可重复，格式 'k: v'")
	c := &common{}
	c.register(fs)
	_ = fs.Parse(args)

	if fs.NArg() < 1 {
		fatal("需要 URL，例如：ghp https://raw.githubusercontent.com/torvalds/linux/master/README")
	}
	target := fs.Arg(0)
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		fatal("URL 不合法: %s", target)
	}

	d := c.dialer()
	if !d.AllowedHost(u.Hostname()) {
		fatal("域名 %s 不在白名单内（可用 -allow 添加）", u.Hostname())
	}

	addr, stop := localServer(c, d)
	defer stop()

	var body io.Reader
	if *data != "" {
		body = strings.NewReader(*data)
	}
	local := "http://" + addr + "/" + u.Hostname() + u.EscapedPath()
	if u.RawQuery != "" {
		local += "?" + u.RawQuery
	}
	req, err := http.NewRequest(*method, local, body)
	if err != nil {
		fatal("%v", err)
	}
	for _, h := range headers {
		k, v, ok := strings.Cut(h, ":")
		if !ok {
			continue
		}
		req.Header.Add(strings.TrimSpace(k), strings.TrimSpace(v))
	}

	start := time.Now()
	client := &http.Client{Timeout: 10 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		fatal("%v", err)
	}
	defer resp.Body.Close()

	via := resp.Header.Get("X-Ghp-Source")
	if via == "" {
		via = "relay"
	}
	if *include {
		fmt.Fprintf(os.Stderr, "%s  [%s]\n", resp.Status, via)
		for k, vs := range resp.Header {
			fmt.Fprintf(os.Stderr, "%s: %s\n", k, strings.Join(vs, ", "))
		}
		fmt.Fprintln(os.Stderr)
	}
	if resp.StatusCode >= 400 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		fatal("%s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}

	saveTo := *out
	if saveTo == "" {
		if saveTo = path.Base(u.Path); saveTo == "/" || saveTo == "." || saveTo == "" {
			saveTo = "download.bin"
		}
	}

	var dst io.Writer = os.Stdout
	var f *os.File
	if *method != http.MethodHead && (saveTo != "-") {
		f, err = os.Create(saveTo)
		if err != nil {
			fatal("无法写入 %s: %v", saveTo, err)
		}
		defer f.Close()
		dst = f
	}

	n, err := io.Copy(dst, resp.Body)
	if err != nil {
		fatal("下载中断: %v", err)
	}
	el := time.Since(start)

	if f != nil {
		fmt.Fprintf(os.Stderr, "%s  %s\n", resp.Status, via)
		fmt.Fprintf(os.Stderr, "已保存 %s  %s / %.2fs  (%s/s)\n",
			saveTo, humanBytes(n), el.Seconds(), humanBits(float64(n)/el.Seconds()))
	}
}

func humanBits(bps float64) string {
	switch {
	case bps >= 1<<20:
		return fmt.Sprintf("%.2f MB", bps/(1<<20))
	case bps >= 1<<10:
		return fmt.Sprintf("%.0f KB", bps/(1<<10))
	}
	return fmt.Sprintf("%.0f B", bps)
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.2f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// ---------------- doctor ----------------

func cmdDoctor(args []string) {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	c := &common{}
	c.register(fs)
	_ = fs.Parse(args)

	d := c.dialer()
	hosts := fs.Args()
	if len(hosts) == 0 {
		hosts = d.Allowed
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	fmt.Println(banner)
	fmt.Printf("\n版本: %s    DoH: %s\n\n", version, strings.Join(d.Resolver.Endpoints, ", "))

	fmt.Printf("%-32s %-17s %-8s %-7s %s\n", "域名", "选中节点", "TLS", "耗时", "证书签发者")
	var okCount int
	for _, h := range hosts {
		res, err := d.Probe(ctx, h)
		if err != nil {
			fmt.Printf("%-32s 失败: %v\n", h, err)
			continue
		}
		okCount++
		fmt.Printf("%-32s %-17s %-8s %-7s %s\n", h, res.IP, res.TLSVersion,
			res.Latency.Round(time.Millisecond), shorten(res.Issuer, 50))
	}
	fmt.Printf("\n%d/%d 个域名可用\n", okCount, len(hosts))

	// raw 的节点逐个实测，给出「谁快」的建议
	if okCount > 0 {
		fmt.Println("\nraw 各节点实测（1MB 样本，含握手）：")
		var results []relay.NodeResult
		for _, h := range hosts {
			if h != "raw.githubusercontent.com" {
				continue
			}
			results = d.NodeSpeed(ctx, h)
		}
		sort.Slice(results, func(i, j int) bool {
			if (results[i].Err == nil) != (results[j].Err == nil) {
				return results[i].Err == nil
			}
			return results[i].KBps > results[j].KBps
		})
		for i, r := range results {
			mark := "  "
			if i == 0 && r.Err == nil {
				mark = "★ "
			}
			if r.Err != nil {
				fmt.Printf("  %s%-16s 连接失败\n", mark, r.IP)
				continue
			}
			fmt.Printf("  %s%-16s %7.0f KB/s   握手 %s\n", mark, r.IP, r.KBps, r.Handshake.Round(time.Millisecond))
		}

		// 镜像也测一下，方便对比
		if c.cdn != "" {
			mirrorURL := strings.TrimSuffix(c.cdn, "/") + "/torvalds/linux@master/MAINTAINERS"
			st := time.Now()
			client := &http.Client{Timeout: 15 * time.Second}
			if resp, err := client.Get(mirrorURL); err == nil {
				n, _ := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				el := time.Since(st)
				if el > 0 && n > 0 {
					fmt.Printf("\n镜像 cdn 对比：%s  %.0f KB/s（%s）\n", resp.Status, float64(n)/1024/el.Seconds(), humanBytes(n))
				}
			} else {
				fmt.Printf("\n镜像不可用：%v\n", err)
			}
		}
	}

	if okCount == 0 {
		os.Exit(1)
	}
}

func shorten(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// ---------------- dns ----------------

func cmdDNS(args []string) {
	fs := flag.NewFlagSet("dns", flag.ExitOnError)
	c := &common{}
	c.register(fs)
	_ = fs.Parse(args)

	hosts := fs.Args()
	if len(hosts) == 0 {
		hosts = splitList(defaultAllow)
	}
	r := doh.New(splitList(c.doh)...)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	fmt.Printf("DoH: %s\n\n", strings.Join(r.Endpoints, ", "))
	for _, h := range hosts {
		start := time.Now()
		ips, err := r.LookupIP(ctx, h)
		if err != nil {
			fmt.Printf("%-32s 失败: %v\n", h, err)
			continue
		}
		var ss []string
		for _, ip := range ips {
			ss = append(ss, ip.String())
		}
		fmt.Printf("%-32s %s  (%s)\n", h, strings.Join(ss, ", "), time.Since(start).Round(time.Millisecond))
	}
}

// ---------------- git ----------------

func cmdGit(args []string) {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	c, rest, err := parseCommon(args, nil)
	if err != nil {
		fatal("%v", err)
	}
	if len(rest) == 0 {
		fatal("需要 git 参数，例如：ghp git ls-remote https://github.com/git/git")
	}
	os.Exit(runGit(c, rest))
}

func cmdClone(args []string) {
	c, rest, err := parseCommon(args, nil)
	if err != nil {
		fatal("%v", err)
	}
	idx := findRepo(rest)
	if idx < 0 {
		fatal("需要仓库，例如：ghp clone octocat/Hello-World")
	}
	repo := rest[idx]
	if !strings.Contains(repo, "://") && !strings.HasPrefix(repo, "git@") {
		repo = "https://github.com/" + strings.TrimPrefix(repo, "/")
	}

	// 保持原参数顺序，只把仓库名规范化
	gitArgs := append([]string{"clone"}, rest[:idx]...)
	gitArgs = append(gitArgs, repo)
	gitArgs = append(gitArgs, rest[idx+1:]...)
	os.Exit(runGit(c, gitArgs))
}

// runGit 起一个临时本地代理，把 https://<host>/ 改写成 http://127.0.0.1:port/<host>/，
// 再执行 git。这样 git 全程走明文本地 http，不需要信任任何自签证书。
func runGit(c *common, gitArgs []string) int {
	d := c.dialer()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fatal("本地监听失败: %v", err)
	}
	addr := ln.Addr().String()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := proxy.New(addr, d)
	srv.CDNBase = c.cdn
	srv.Logger = nil // 安静一点
	go func() { _ = srv.Serve(ctx, ln) }()

	args := []string{}
	for _, h := range d.Allowed {
		args = append(args, "-c", fmt.Sprintf("url.http://%s/%s/.insteadOf=https://%s/", addr, h, h))
		args = append(args, "-c", fmt.Sprintf("url.http://%s/%s/.insteadOf=https://www.%s/", addr, h, h))
	}
	args = append(args, gitArgs...)

	cmd := exec.Command("git", args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")

	if c.verbose {
		fmt.Fprintf(os.Stderr, "git %s\n", strings.Join(args, " "))
	}
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		fmt.Fprintln(os.Stderr, "执行 git 失败:", err)
		return 1
	}
	return 0
}

// ---------------- on / off / env ----------------

// gitKeys 返回本工具会写入的 git 配置项。
func gitKeys(addr string) []string {
	keys := make([]string, 0, len(splitList(defaultAllow))*2)
	for _, h := range splitList(defaultAllow) {
		keys = append(keys, fmt.Sprintf("url.http://%s/%s/.insteadOf", addr, h))
	}
	return keys
}

func cmdOn(args []string) {
	fs := flag.NewFlagSet("on", flag.ExitOnError)
	addr := fs.String("addr", defaultAddr, "代理地址")
	_ = fs.Parse(args)

	for _, h := range splitList(defaultAllow) {
		key := fmt.Sprintf("url.http://%s/%s/.insteadOf", *addr, h)
		// 先清空再逐条加，避免重复运行堆出一堆重复项
		_ = exec.Command("git", "config", "--global", "--unset-all", key).Run()
		for _, prefix := range []string{"https://", "https://www."} {
			val := prefix + h + "/"
			if out, err := exec.Command("git", "config", "--global", "--add", key, val).CombinedOutput(); err != nil {
				fatal("写 git 配置失败: %v %s", err, strings.TrimSpace(string(out)))
			}
		}
	}
	fmt.Printf("已开启：git 的 github 相关域名改写为 http://%s/...\n", *addr)
	fmt.Println("记得让 ghp 服务开着（ghp）；取消用 ghp off。")
}

func cmdOff(args []string) {
	fs := flag.NewFlagSet("off", flag.ExitOnError)
	addr := fs.String("addr", defaultAddr, "代理地址")
	_ = fs.Parse(args)

	for _, h := range splitList(defaultAllow) {
		key := fmt.Sprintf("url.http://%s/%s/.insteadOf", *addr, h)
		if err := exec.Command("git", "config", "--global", "--unset-all", key).Run(); err != nil {
			_ = err // 本来就没配，忽略
		}
	}
	fmt.Println("已关闭：git 里的本地代理改写已移除。")
}

func cmdEnv(args []string) {
	fs := flag.NewFlagSet("env", flag.ExitOnError)
	addr := fs.String("addr", defaultAddr, "代理地址")
	c := &common{}
	c.register(fs)
	_ = fs.Parse(args)

	d := c.dialer()
	fmt.Println("# 先运行 ghp，然后把下面的命令粘进终端（或者直接用 ghp on）：")
	for _, h := range d.Allowed {
		fmt.Printf("git config --global url.\"http://%s/%s/\".insteadOf \"https://%s/\"\n", *addr, h, h)
	}
	fmt.Println()
	fmt.Println("# 取消：ghp off")
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "ghp: "+format+"\n", args...)
	os.Exit(1)
}
