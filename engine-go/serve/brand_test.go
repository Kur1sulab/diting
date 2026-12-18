package serve

import (
	"io/fs"
	"strings"
	"testing"
)

// Brand contract (inverted from the superseded Wing layer): the embedded web
// must not carry Wing/artex assets, tokens or offset rules, and must present
// Jianwei's own text wordmark on a real Apple Glass token layer.
func TestWebBrandHasNoWingOrArtexResidue(t *testing.T) {
	for _, forbidden := range []string{"web/wing.svg", "web/brand-wing.svg", "web/assets/wing.svg"} {
		if _, err := fs.Stat(webFS, forbidden); err == nil {
			t.Fatalf("%s 必须不存在：品牌位只能是产品自己的文本字标", forbidden)
		}
	}

	residue := []string{
		"--wing-", "wing.svg", "brand-wing", ".wing", "brand-rule",
		"artex", "engrave", "data-word", "--fringe", "ink-blue", "ink-red", "套色", "刻线", "Wing",
	}
	entries, err := fs.ReadDir(webFS, "web")
	if err != nil {
		t.Fatalf("读取内嵌 web 目录: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || strings.HasSuffix(entry.Name(), ".png") || strings.HasSuffix(entry.Name(), ".test.js") {
			continue
		}
		data, err := fs.ReadFile(webFS, "web/"+entry.Name())
		if err != nil {
			t.Fatalf("读取内嵌资源 %s: %v", entry.Name(), err)
		}
		text := string(data)
		for _, token := range residue {
			if strings.Contains(text, token) {
				t.Errorf("%s 仍含旧视觉语言残留 %q；Apple Glass 不得混用旧层", entry.Name(), token)
			}
		}
	}
}

func TestWebBrandUsesJianweiTextAndAppleGlass(t *testing.T) {
	html, err := fs.ReadFile(webFS, "web/index.html")
	if err != nil {
		t.Fatalf("读取 index.html: %v", err)
	}
	page := string(html)
	if !strings.Contains(page, `<span class="brand-word">JIANWEI</span>`) {
		t.Error(`index.html 品牌位必须是产品自己的文本字标 <span class="brand-word">JIANWEI</span>`)
	}
	if !strings.Contains(page, "见微") {
		t.Error("index.html 必须包含中文展示名 见微")
	}
	if !strings.Contains(page, `data-theme="dark"`) {
		t.Error("index.html 必须默认 data-theme=dark")
	}
	if !strings.Contains(page, "jianwei:theme") || !strings.Contains(page, "jianwei:theme.v2") {
		t.Error("index.html 首帧主题脚本必须使用独立 localStorage key 与迁移标记")
	}
	scriptAt := strings.Index(page, "jianwei:theme")
	styleAt := strings.Index(page, `rel="stylesheet"`)
	if scriptAt < 0 || styleAt < 0 || scriptAt > styleAt {
		t.Error("主题首帧脚本必须在样式表之前执行，避免闪色")
	}
	for _, hook := range []string{`id="timeline"`, `id="timeline-wrap"`, `id="timeline-meta"`} {
		if !strings.Contains(page, hook) {
			t.Errorf("index.html 缺少时间线真实节点 %s", hook)
		}
	}

	tokens, err := fs.ReadFile(webFS, "web/tokens.css")
	if err != nil {
		t.Fatalf("读取 tokens.css: %v", err)
	}
	tokenText := string(tokens)
	for _, want := range []string{
		"--glass-bg: #0F1217",
		"[data-theme=\"light\"]",
		"--glass-bg: #F6F7F9",
		"--glass-panel: rgba(26,30,38,.86)",
		"--glass-panel: rgba(255,255,255,.86)",
		"backdrop-filter: blur(20px)",
		"border-radius: 16px",
	} {
		if !strings.Contains(tokenText, want) {
			t.Errorf("tokens.css 缺少 Apple Glass 契约 %q", want)
		}
	}
	if strings.Contains(tokenText, "gradient(") {
		t.Error("tokens.css 不得包含渐变装饰")
	}
	if !strings.Contains(tokenText, ".brand-word") {
		t.Error("tokens.css 必须提供文本字标 .brand-word（纯文本，无套色伪元素）")
	}
	if strings.Contains(tokenText, "::before") && strings.Contains(tokenText, "attr(data-word)") {
		t.Error("品牌字标不得再使用套色偏移伪元素")
	}

	app, err := fs.ReadFile(webFS, "web/app.js")
	if err != nil {
		t.Fatalf("读取 app.js: %v", err)
	}
	appText := string(app)
	for _, want := range []string{
		"/api/timeline", "renderTimeline", "timeline-error", "timeline-empty",
		"missing_reason", "change_kind_missing",
	} {
		if !strings.Contains(appText, want) {
			t.Errorf("app.js 必须真实接线时间线（缺少 %q）", want)
		}
	}
	if strings.Contains(appText, "未命名资产-") {
		t.Error("app.js 不得为缺失 asset_key 伪造资产名")
	}
	if strings.Contains(appText, "缺失目击原因：${state.timelineError}") {
		t.Error("app.js 不得把接口/网络错误统称为缺失目击")
	}

	themeJS, err := fs.ReadFile(webFS, "web/theme.js")
	if err != nil {
		t.Fatalf("读取 theme.js: %v", err)
	}
	themeText := string(themeJS)
	for _, want := range []string{"beforeprint", "afterprint", "jianwei:theme", "jianwei:theme.v2", "diting:theme"} {
		if !strings.Contains(themeText, want) {
			t.Errorf("theme.js 缺少主题迁移/打印能力 %q", want)
		}
	}
}
