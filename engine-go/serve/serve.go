package serve

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Kur1sulab/diting/engine-go/cli"
	"github.com/Kur1sulab/diting/engine-go/report"
	"github.com/Kur1sulab/diting/engine-go/subdomain"
)

//go:embed web
var webFS embed.FS

// init 把 serve 包里的只读账本导出能力注册给 cli。serve 已 import cli，
// 反向 import 成环；标准入口 cmd/diting 同时链接两者，`diting export`
// 因此拿到真实实现（loadLedger + ExportKaraScope）。
func init() {
	cli.KaraScopeFileExporter = ExportKaraScopeFile
}

// Server 是 Web 控制台的进程内状态。
type Server struct {
	store *Store
	ai    AIConfig

	// 下面两个是子域/存活两步的注入点：默认走真实实现，
	// 测试里换成桩函数，域分支就能离线跑通（不联 crt.sh）。
	subsFn   func(ctx context.Context, domain, out string) ([]string, error)
	verifyFn func(ctx context.Context, out string, workers int, doHTTP bool) []subdomain.VerifyRow
}

// Run 是 `diting serve` 的入口。
//
//	diting serve [--addr 127.0.0.1:8788] [--open] [--allow-remote]
func Run(args []string) int {
	addr := "127.0.0.1:8788"
	open := false
	allowRemote := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--addr", "-addr":
			if i+1 < len(args) {
				addr = args[i+1]
				i++
			}
		case "--open", "-open":
			open = true
		case "--allow-remote", "-allow-remote":
			allowRemote = true
		case "--help", "-h", "help":
			fmt.Print(`diting serve —— Web 控制台

  diting serve [--addr 127.0.0.1:8788] [--open] [--allow-remote]

环境变量（AI 研判 / 问答；旧名 DITING_AI_* 仍兼容读取）:
  DITING_AI_BASE    OpenAI 兼容端点，默认 https://api.openai.com/v1
  DITING_AI_KEY     API key；本地端点可留空
  DITING_AI_MODEL   模型名，默认 gpt-4o-mini
`)
			return 0
		default:
			if strings.HasPrefix(args[i], "-") {
				fmt.Printf("[!] 未知参数: %s\n", args[i])
				return 2
			}
		}
	}

	srv := &Server{
		store:    NewStore(),
		ai:       LoadAIConfig(),
		subsFn:   subdomain.RunContext,
		verifyFn: subdomain.RunVerifyContext,
	}
	if !allowRemote && !isLoopbackBind(addr) {
		fmt.Printf("[!] refusing non-loopback bind %q; use --allow-remote to enable it\n", addr)
		return 2
	}
	mux := buildMux(srv)
	hs := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	url := "http://" + addr
	fmt.Printf("diting %s · Web 控制台\n", cli.Version)

	// 端口被占（本地常驻代理很容易撞 8788）就顺延找空位，最多试 10 个。
	ln, realAddr, lerr := listenWithFallback(addr, 10)
	if lerr != nil {
		fmt.Printf("[!] 服务启动失败: %v\n", lerr)
		return 1
	}
	if realAddr != addr {
		fmt.Printf("  端口   %s 被占用，已顺延到 %s\n", addr, realAddr)
	}
	url = "http://" + realAddr
	fmt.Printf("  地址   %s\n", url)
	fmt.Printf("  AI     %s\n", aiStatusLine(srv.ai))
	fmt.Printf("  停止   Ctrl-C\n")
	if open {
		go func() {
			time.Sleep(400 * time.Millisecond)
			openBrowser(url)
		}()
	}
	if err := hs.Serve(ln); err != nil && err != http.ErrServerClosed {
		fmt.Printf("[!] 服务异常退出: %v\n", err)
		return 1
	}
	return 0
}

// listenWithFallback 从 addr 起顺延找可用端口（host 不变，端口 +1）。
func listenWithFallback(addr string, tries int) (net.Listener, string, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, addr, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, addr, err
	}
	var lastErr error
	for i := 0; i < tries; i++ {
		try := net.JoinHostPort(host, strconv.Itoa(port+i))
		ln, err := net.Listen("tcp", try)
		if err == nil {
			return ln, try, nil
		}
		lastErr = err
	}
	return nil, addr, lastErr
}

// buildMux 组装路由（单独拆出来，测试可以直接对着它发请求）。
// 静态页面自带禁缓存头——本地工具改完前端要能立刻看到效果。
func buildMux(srv *Server) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/env", srv.hEnv)
	mux.HandleFunc("GET /api/jobs", srv.hList)
	mux.HandleFunc("POST /api/jobs", srv.hCreate)
	mux.HandleFunc("GET /api/jobs/{id}", srv.hDetail)
	mux.HandleFunc("POST /api/jobs/{id}/answer", srv.hAnswer)
	mux.HandleFunc("POST /api/jobs/{id}/stop", srv.hStop)
	mux.HandleFunc("GET /api/jobs/{id}/events", srv.hEvents)
	mux.HandleFunc("GET /api/coverage", srv.handleCoverage)
	mux.HandleFunc("GET /api/timeline", srv.hTimeline)
	// 只在 /api 下拦截非法方法：/api/kara-scope.json 与
	// /api/jobs/{id}/kara-scope.json 不注册方法前缀，处理器自己拒绝非 GET，
	// 避免落到静态 mux 的“/”得到 404 而不是 405。
	mux.HandleFunc("/api/kara-scope.json", srv.hKaraScope)
	mux.HandleFunc("/api/jobs/{id}/kara-scope.json", srv.hJobKaraScope)
	mux.HandleFunc("POST /api/ai/analyze", srv.hAnalyze)
	mux.HandleFunc("POST /api/ai/ask", srv.hAsk)
	mux.HandleFunc("GET /api/jobs/{id}/report.md", srv.hReport)
	mux.HandleFunc("/", srv.hStatic)
	return noCache(csrfProtection(mux))
}

func isLoopbackBind(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func csrfProtection(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isStateChangingMethod(r.Method) {
			next.ServeHTTP(w, r)
			return
		}

		fetchSites := r.Header.Values("Sec-Fetch-Site")
		if len(fetchSites) > 1 {
			writeCSRFError(w, "CSRF fetch metadata check failed")
			return
		}
		if len(fetchSites) == 1 {
			site := strings.ToLower(strings.TrimSpace(fetchSites[0]))
			if site != "same-origin" && site != "none" {
				writeCSRFError(w, "CSRF cross-origin request rejected")
				return
			}
		}

		origins := r.Header.Values("Origin")
		if len(origins) > 1 {
			writeCSRFError(w, "CSRF origin check failed")
			return
		}
		origin := ""
		if len(origins) == 1 {
			origin = strings.TrimSpace(origins[0])
		}
		if origin != "" {
			if !sameOrigin(r, origin) {
				writeCSRFError(w, "CSRF origin check failed")
				return
			}
		} else {
			contentTypes := r.Header.Values("Content-Type")
			if len(contentTypes) != 1 || !isJSONContentType(contentTypes[0]) {
				writeCSRFError(w, "CSRF origin check failed")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func writeCSRFError(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(message + "\n"))
}

func isStateChangingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func isJSONContentType(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	return err == nil && strings.EqualFold(mediaType, "application/json")
}

func sameOrigin(r *http.Request, origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.User != nil || u.Scheme == "" || u.Host == "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path != "" {
		return false
	}
	requestScheme := "http"
	if r.TLS != nil {
		requestScheme = "https"
	}
	if !strings.EqualFold(u.Scheme, requestScheme) {
		return false
	}
	requestHost := r.Host
	if requestHost == "" && r.URL != nil {
		requestHost = r.URL.Host
	}
	requestAuthority, ok := canonicalAuthority(requestHost, requestScheme)
	if !ok {
		return false
	}
	originAuthority, ok := canonicalAuthority(u.Host, u.Scheme)
	return ok && requestAuthority == originAuthority
}

func canonicalAuthority(rawHost, scheme string) (string, bool) {
	rawHost = strings.TrimSpace(rawHost)
	if rawHost == "" || strings.Contains(rawHost, "@") {
		return "", false
	}

	host, port := rawHost, ""
	if strings.HasPrefix(rawHost, "[") {
		end := strings.IndexByte(rawHost, ']')
		if end < 0 {
			return "", false
		}
		host = rawHost[1:end]
		rest := rawHost[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", false
			}
			port = rest[1:]
		}
	} else if strings.Count(rawHost, ":") == 1 {
		parts := strings.SplitN(rawHost, ":", 2)
		host, port = parts[0], parts[1]
	} else if strings.Count(rawHost, ":") > 1 {
		return "", false
	}
	if host == "" || strings.ContainsAny(host, "/?#") {
		return "", false
	}
	host = strings.ToLower(host)
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	if port == "" {
		switch strings.ToLower(scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		default:
			return "", false
		}
	} else {
		portNum, err := strconv.Atoi(port)
		if err != nil || portNum < 1 || portNum > 65535 {
			return "", false
		}
		port = strconv.Itoa(portNum)
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + ":" + port, true
}

func aiStatusLine(c AIConfig) string {
	if c.Ready {
		return fmt.Sprintf("就绪（%s @ %s）", c.Model, c.Base)
	}
	return "未配置（" + c.Note + "）"
}

// noCache：本地页面禁用缓存，避免改了前端却被浏览器旧副本顶住。
func noCache(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		h.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func errJSON(w http.ResponseWriter, code int, format string, args ...any) {
	writeJSON(w, code, map[string]any{"error": fmt.Sprintf(format, args...)})
}

// ── 子域/存活两步的注入点（测试可替换）──────────────────────────

func (s *Server) subsCall(ctx context.Context, domain, out string) ([]string, error) {
	if s.subsFn != nil {
		return s.subsFn(ctx, domain, out)
	}
	return subdomain.RunContext(ctx, domain, out)
}

func (s *Server) verifyCall(ctx context.Context, out string, workers int) []subdomain.VerifyRow {
	if s.verifyFn != nil {
		return s.verifyFn(ctx, out, workers, true)
	}
	return subdomain.RunVerifyContext(ctx, out, workers, true)
}

// ── 基础信息 ────────────────────────────────────────────────────

func (s *Server) hEnv(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"name":         "diting",
		"product":      TimelineProduct,
		"display_name": TimelineDisplayName,
		"version":      cli.Version,
		"go":           runtime.Version(),
		"platform":     runtime.GOOS + "/" + runtime.GOARCH,
		"ai": map[string]any{
			"ready": s.ai.Ready, "model": s.ai.Model, "base": s.ai.Base, "note": s.ai.Note,
		},
	})
}

// ── 任务 ────────────────────────────────────────────────────────

func (s *Server) hList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"jobs": s.store.List()})
}

func (s *Server) hCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Target string `json:"target"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		errJSON(w, 400, "请求体解析失败")
		return
	}
	j, err := s.start(req.Target)
	if err != nil {
		errJSON(w, 400, "%v", err)
		return
	}
	writeJSON(w, 201, j.View())
}

func (s *Server) hDetail(w http.ResponseWriter, r *http.Request) {
	j, ok := s.store.Get(r.PathValue("id"))
	if !ok {
		errJSON(w, 404, "任务不存在")
		return
	}
	writeJSON(w, 200, j.View())
}

// hAnswer appends a fresh answer derived only from the existing ledger. The
// request has no editable answer payload: wording, counts and receipt remain
// facts owned by the persisted ledger.
func (s *Server) hAnswer(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		errJSON(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	id := r.PathValue("id")
	if id == "" {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) >= 3 && parts[0] == "api" && parts[1] == "jobs" {
			id = parts[2]
		}
	}
	j, ok := s.store.Get(id)
	if !ok {
		errJSON(w, http.StatusNotFound, "任务不存在")
		return
	}
	gate := j.terminalMutex()
	gate.Lock()
	defer gate.Unlock()

	j.mu.Lock()
	ledger := j.ledger
	ledgerFile := j.ledgerFile
	if ledger == nil && ledgerFile != "" {
		loaded, err := loadLedger(ledgerFile, ledgerRoot(j.Target))
		if err != nil {
			j.mu.Unlock()
			errJSON(w, http.StatusInternalServerError, "账本读取失败")
			return
		}
		ledger = loaded
		j.ledger = loaded
	}
	j.mu.Unlock()
	if ledger == nil {
		errJSON(w, http.StatusConflict, "当前任务没有可重新生成的账本回答")
		return
	}
	if ledger.LatestAnswer() == nil {
		errJSON(w, http.StatusConflict, "当前任务没有可重新生成的账本回答")
		return
	}
	if ledger.RegenerateLatest(time.Now().UTC()) == nil {
		errJSON(w, http.StatusConflict, "当前任务没有可重新生成的账本回答")
		return
	}
	if ledgerFile != "" {
		if err := saveLedger(ledgerFile, ledger); err != nil {
			errJSON(w, http.StatusInternalServerError, "账本写入失败")
			return
		}
	}
	writeJSON(w, http.StatusOK, j.View())
}

func (s *Server) hStop(w http.ResponseWriter, r *http.Request) {
	j, ok := s.store.Get(r.PathValue("id"))
	if !ok {
		errJSON(w, 404, "任务不存在")
		return
	}
	if j.cancel != nil {
		j.cancel()
	}
	writeJSON(w, 200, j.View())
}

// hEvents 用 SSE 推实时日志与步骤状态；连上先发一次全量快照。
func (s *Server) hEvents(w http.ResponseWriter, r *http.Request) {
	j, ok := s.store.Get(r.PathValue("id"))
	if !ok {
		errJSON(w, 404, "任务不存在")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		errJSON(w, 500, "当前连接不支持流式推送")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)

	ch := j.subscribe()
	defer j.unsubscribe(ch)

	send := func(e Event) bool {
		b, err := json.Marshal(e)
		if err != nil {
			return true
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	if !send(Event{Type: "job", Job: j.View()}) {
		return
	}
	hb := time.NewTicker(20 * time.Second)
	defer hb.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case e, ok := <-ch:
			if !ok {
				return
			}
			if !send(e) {
				return
			}
		case <-hb.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// ── AI ──────────────────────────────────────────────────────────

func (s *Server) hAnalyze(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req)
	j, ok := s.store.Get(req.ID)
	if !ok {
		errJSON(w, 404, "任务不存在")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 150*time.Second)
	defer cancel()
	rep, err := s.analyze(ctx, j)
	if err != nil {
		errJSON(w, 502, "%v", err)
		return
	}
	writeJSON(w, 200, rep)
}

func (s *Server) hAsk(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
		Q  string `json:"q"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		errJSON(w, 400, "请求体解析失败")
		return
	}
	if strings.TrimSpace(req.Q) == "" {
		errJSON(w, 400, "问题不能为空")
		return
	}
	j, ok := s.store.Get(req.ID)
	if !ok {
		errJSON(w, 404, "任务不存在")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 150*time.Second)
	defer cancel()
	ans, err := s.ask(ctx, j, req.Q)
	if err != nil {
		errJSON(w, 502, "%v", err)
		return
	}
	writeJSON(w, 200, map[string]any{"answer": ans})
}

// ── 报告导出 ────────────────────────────────────────────────────

// hReport 把产物目录里的实测结果渲染成 Markdown 报告（报告内容全部来自落盘产物）。
func (s *Server) hReport(w http.ResponseWriter, r *http.Request) {
	j, ok := s.store.Get(r.PathValue("id"))
	if !ok {
		errJSON(w, 404, "任务不存在")
		return
	}
	b := report.Collect(j.Out, j.Target)
	md := report.RenderMD(b)
	name := "diting-" + cli.OutdirName(j.Target) + ".md"
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = w.Write([]byte(md))
}

// ── Kara 资产范围导出（只读投影）─────────────────────────────────

// hKaraScope 导出“最新有证据任务”的资产范围（与 /api/timeline 相同的
// latestTimelineLedger 选择语义）。纯读取：不写账本、不追加 Answer。
func (s *Server) hKaraScope(w http.ResponseWriter, r *http.Request) {
	if !karaScopeMethodOK(w, r) {
		return
	}
	s.writeKaraScope(w, s.latestTimelineLedger())
}

// hJobKaraScope 导出指定任务账本的资产范围。读取账本文件时只加载快照，
// 不调用任何会落盘的路径（不 RegenerateLatest、不 saveLedger）。
func (s *Server) hJobKaraScope(w http.ResponseWriter, r *http.Request) {
	if !karaScopeMethodOK(w, r) {
		return
	}
	j, ok := s.store.Get(r.PathValue("id"))
	if !ok {
		errJSON(w, http.StatusNotFound, "任务不存在")
		return
	}
	ledger, err := j.timelineLedger()
	if err != nil {
		errJSON(w, http.StatusInternalServerError, "账本读取失败")
		return
	}
	s.writeKaraScope(w, ledger)
}

func karaScopeMethodOK(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	errJSON(w, http.StatusMethodNotAllowed, "只支持 GET")
	return false
}

func (s *Server) writeKaraScope(w http.ResponseWriter, ledger *Ledger) {
	var snapshot LedgerSnapshot
	if ledger != nil {
		snapshot = NewLedgerSnapshot(ledger)
	}
	scope, err := ExportKaraScope(snapshot, time.Now().UTC())
	if err != nil {
		errJSON(w, http.StatusInternalServerError, "导出 kara asset-scope 失败: %v", err)
		return
	}
	writeJSON(w, http.StatusOK, scope)
}

// ExportKaraScopeFile 读取账本文件、投影为 kara.asset-scope/v1 并原子写出
// JSON。只调用现有 loadLedger / ExportKaraScope，不复制私有实现；输出路径
// 拒绝 symlink / hardlink / 目录，避免把只读导出变成任意文件覆写面。
func ExportKaraScopeFile(ledgerPath, root, outputPath string, generatedAt time.Time) error {
	ledgerPath = strings.TrimSpace(ledgerPath)
	outputPath = strings.TrimSpace(outputPath)
	if ledgerPath == "" {
		return fmt.Errorf("缺少账本路径")
	}
	if outputPath == "" {
		return fmt.Errorf("缺少导出输出路径")
	}
	if generatedAt.IsZero() {
		return fmt.Errorf("导出 kara asset-scope 需要显式 generated_at 时间")
	}
	if err := validateKaraScopeOutput(outputPath); err != nil {
		return err
	}
	loaded, err := loadLedger(ledgerPath, root)
	if err != nil {
		return err
	}
	scope, err := ExportKaraScope(NewLedgerSnapshot(loaded), generatedAt)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(scope, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化 kara asset-scope: %w", err)
	}
	data = append(data, '\n')
	return writeKaraScopeOutput(outputPath, data)
}

// validateKaraScopeOutput 拒绝目录、符号链接、硬链接以及无法命名的路径。
func validateKaraScopeOutput(path string) error {
	if path == "" {
		return fmt.Errorf("导出输出路径为空")
	}
	if strings.HasSuffix(path, "/") || strings.HasSuffix(path, string(os.PathSeparator)) {
		return fmt.Errorf("导出输出路径是目录: %s", path)
	}
	base := filepath.Base(path)
	if base == "." || base == ".." || base == string(os.PathSeparator) {
		return fmt.Errorf("导出输出路径缺少文件名: %s", path)
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("检查导出输出路径 %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("导出输出路径是符号链接: %s", path)
	}
	if info.IsDir() {
		return fmt.Errorf("导出输出路径是目录: %s", path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("导出输出路径不是普通文件: %s", path)
	}
	if n, ok := karaPathNlink(path); ok && n > 1 {
		return fmt.Errorf("导出输出路径是硬链接（nlink=%d）: %s", n, path)
	}
	return nil
}

// karaFileNlink 读取 Stat_t.Nlink（Unix），Windows 无该字段时返回 false。
func karaFileNlink(info os.FileInfo) (uint64, bool) {
	if info == nil {
		return 0, false
	}
	v := reflect.ValueOf(info.Sys())
	if !v.IsValid() {
		return 0, false
	}
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return 0, false
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return 0, false
	}
	f := v.FieldByName("Nlink")
	if !f.IsValid() {
		return 0, false
	}
	switch f.Kind() {
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return f.Uint(), true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if n := f.Int(); n > 0 {
			return uint64(n), true
		}
	}
	return 0, false
}

// writeKaraScopeOutput 同目录临时文件 + rename，避免半截 JSON；写前与
// rename 前各校验一次目标类型，缩小竞态窗口。
func writeKaraScopeOutput(path string, data []byte) error {
	if err := validateKaraScopeOutput(path); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("创建导出目录: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".kara-scope-*.tmp")
	if err != nil {
		return fmt.Errorf("创建导出临时文件: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("设置导出临时文件权限: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("写入导出临时文件: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("同步导出临时文件: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭导出临时文件: %w", err)
	}
	if err := validateKaraScopeOutput(path); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("替换导出文件: %w", err)
	}
	return nil
}

// ── 静态资源 ────────────────────────────────────────────────────

func (s *Server) hStatic(w http.ResponseWriter, r *http.Request) {
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		http.Error(w, "静态资源缺失", 500)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/")
	if name == "" {
		name = "index.html"
	}
	b, err := fs.ReadFile(sub, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	switch {
	case strings.HasSuffix(name, ".html"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	case strings.HasSuffix(name, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case strings.HasSuffix(name, ".js"):
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	case strings.HasSuffix(name, ".svg"):
		w.Header().Set("Content-Type", "image/svg+xml")
	default:
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	_, _ = w.Write(b)
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		log.Printf("打开浏览器失败（请手动访问 %s）", url)
	}
}
