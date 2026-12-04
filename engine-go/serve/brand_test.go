package serve

import (
	"io/fs"
	"strings"
	"testing"
)

// 品牌位回归：Hermes 首页的翅膀是别人的品牌资产，产品界面里不得出现，
// 也不得改成剪影/描边/改名文件等「换皮复用」。断言故意写成反向约束，
// 防止以后有人把翅膀、mask 或指针拉动逻辑抄回来。
func TestWebBrandHasNoHermesWing(t *testing.T) {
	for _, forbidden := range []string{"web/wing.svg", "web/brand-wing.svg", "web/assets/wing.svg"} {
		if _, err := fs.Stat(webFS, forbidden); err == nil {
			t.Fatalf("%s 必须不存在：品牌位只能是产品自己的字标", forbidden)
		}
	}

	residue := []string{"--wing-mask", "wing.svg", "brand-wing", "--wing-pull", "class=\"wing"}
	for _, name := range []string{"web/index.html", "web/style.css", "web/tokens.css", "web/app.js"} {
		data, err := fs.ReadFile(webFS, name)
		if err != nil {
			t.Fatalf("读取内嵌资源 %s: %v", name, err)
		}
		text := string(data)
		for _, token := range residue {
			if strings.Contains(text, token) {
				t.Errorf("%s 仍含翅膀残留 %q；品牌位只允许 product 字标 + 套色微偏", name, token)
			}
		}
	}

	html, err := fs.ReadFile(webFS, "web/index.html")
	if err != nil {
		t.Fatalf("读取 index.html: %v", err)
	}
	if !strings.Contains(string(html), `class="brand-word" data-word="DITING"`) {
		t.Error(`index.html 顶栏品牌位必须是 <span class="brand-word" data-word="DITING">DITING</span>`)
	}

	tokens, err := fs.ReadFile(webFS, "web/tokens.css")
	if err != nil {
		t.Fatalf("读取 tokens.css: %v", err)
	}
	if !strings.Contains(string(tokens), ".brand-word") {
		t.Error("tokens.css 必须提供 .brand-word 套色字标规则")
	}
}
