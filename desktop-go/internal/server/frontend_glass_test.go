package server

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// frontendDir resolves the embedded desktop frontend from this package's
// source directory. desktop-go/main.go embeds this exact directory with
// //go:embed frontend, so the build gate and these contract tests read the
// same shipped bytes.
func frontendDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("..", "..", "frontend")
	if _, err := os.Stat(filepath.Join(dir, "index.html")); err != nil {
		t.Fatalf("找不到桌面前端目录 %s: %v", dir, err)
	}
	return dir
}

func readFrontend(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(frontendDir(t), name))
	if err != nil {
		t.Fatalf("读取前端文件 %s: %v", name, err)
	}
	return string(data)
}

// The desktop WebView2 entry is a delivered surface too: it must present the
// Jianwei/见微 text wordmark, the Apple Glass token layer and the theme switch
// instead of the superseded Diting/artex skin.
func TestFrontendBrandUsesJianweiAndDropsDitingArtex(t *testing.T) {
	page := readFrontend(t, "index.html")
	for _, want := range []string{
		`<html lang="zh-CN" data-theme="dark">`,
		`<title>见微 Jianwei · 信息收集工具</title>`,
		`<span class="brand-word">JIANWEI</span>`,
		`<span class="brand-cn">见微</span>`,
		`<script src="js/theme-boot.js"></script>`,
		`id="theme-toggle"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("index.html 缺少 Jianwei Apple Glass 契约 %q", want)
		}
	}
	for _, forbidden := range []string{"谛听", "Diting", "data-artex", "artex", "brand-mark"} {
		if strings.Contains(page, forbidden) {
			t.Errorf("index.html 仍含旧品牌/旧视觉桥残留 %q", forbidden)
		}
	}
	for _, removed := range []string{"css/artex.css", "css/artex-diting.css"} {
		if _, err := os.Stat(filepath.Join(frontendDir(t), removed)); err == nil {
			t.Errorf("%s 必须删除：第二套入口不得再加载 artex 视觉桥", removed)
		}
	}
	bootAt := strings.Index(page, `<script src="js/theme-boot.js"></script>`)
	styleAt := strings.Index(page, `rel="stylesheet"`)
	if bootAt < 0 || styleAt < 0 || bootAt > styleAt {
		t.Error("主题首帧脚本必须在样式表之前执行，避免闪色")
	}
}

func TestFrontendUsesSharedAppleGlassTokensAndBlur(t *testing.T) {
	tokens := readFrontend(t, "css/tokens.css")
	styles := readFrontend(t, "css/app.css")
	for _, want := range []string{
		"--glass-bg: #0F1217;",
		`[data-theme="light"]`,
		"--glass-bg: #F6F7F9;",
		"--glass-panel: rgba(26,30,38,.86);",
		"--glass-panel: rgba(255,255,255,.86);",
		"--glass-line: rgba(242,244,248,.16);",
		"--glass-line: rgba(17,24,39,.16);",
		"--glass-text: #F4F6FA;",
		"--glass-text: #111827;",
		"--glass-accent: #5AA9FF;",
		"--glass-accent: #0B5CCC;",
		"--glass-blur: blur(20px);",
		"--glass-radius-panel: 16px;",
		"--glass-radius-control: 10px;",
		"--density: 16px;",
	} {
		if !strings.Contains(tokens, want) {
			t.Errorf("tokens.css 缺少 Apple Glass 契约 %q", want)
		}
	}
	for _, want := range []string{
		"backdrop-filter: blur(20px)",
		"border-radius: var(--glass-radius-panel)",
		"padding: var(--pad)",
		"background: var(--glass-panel)",
	} {
		if !strings.Contains(styles, want) {
			t.Errorf("app.css 缺少玻璃面板实现 %q", want)
		}
	}
}

func TestFrontendThemeBootstrapAndToggleAreWired(t *testing.T) {
	boot := readFrontend(t, "js/theme-boot.js")
	theme := readFrontend(t, "js/theme.js")
	for _, want := range []string{"jianwei:theme", "jianwei:theme.v2", "diting:theme", "recon.theme"} {
		if !strings.Contains(boot, want) {
			t.Errorf("theme-boot.js 缺少主题迁移契约 %q", want)
		}
	}
	for _, want := range []string{"jianwei:theme", "jianwei:theme.v2", "theme-toggle", "aria-pressed", "localStorage"} {
		if !strings.Contains(theme, want) {
			t.Errorf("theme.js 缺少主题切换契约 %q", want)
		}
	}
	page := readFrontend(t, "index.html")
	for _, script := range []string{"js/api.js", "js/theme.js", "js/app.js", "js/views/tasks.js", "js/views/new.js", "js/views/detail.js", "js/views/evidence.js", "js/views/settings.js"} {
		if !strings.Contains(page, `<script src="`+script+`"></script>`) {
			t.Errorf("index.html 缺少入口脚本 %s", script)
		}
	}
}

func TestFrontendHasNoLegacyVisualResidue(t *testing.T) {
	root := frontendDir(t)
	residue := []string{
		"art" + "ex", "AR " + "TEX", "data-" + "artex", "谛" + "听", "Diting",
		"Slate " + "Sonar", "石板" + "声呐", "青" + "鹤", "声" + "呐",
		"brand-" + "mark", "--dot-" + "grid", "zeb" + "ra", "grad" + "ient(",
		"clip-" + "path", "engra" + "ve",
	}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".html") && !strings.HasSuffix(name, ".css") && !strings.HasSuffix(name, ".js") && !strings.HasSuffix(name, ".md") {
			return nil
		}
		if strings.HasSuffix(name, ".test.js") {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		text := string(data)
		for _, token := range residue {
			if strings.Contains(text, token) {
				t.Errorf("%s 仍含旧视觉语言残留 %q；Jianwei Apple Glass 不得混用旧层", filepath.Base(path), token)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("扫描桌面前端资源: %v", err)
	}
}
