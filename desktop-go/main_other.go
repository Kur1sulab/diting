//go:build !windows

// diting-desktop 的桌面壳只在 Windows 上实现（WebView2 + user32/kernel32）。
// 其它平台保留一个明确的占位入口：否则 `go build ./...` 会直接报
// 「build constraints exclude all Go files」，说不清是「本平台不支持」还是「代码坏了」。
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "diting-desktop 桌面壳仅支持 Windows（WebView2 + user32/kernel32）。")
	fmt.Fprintln(os.Stderr, "本平台请改用：")
	fmt.Fprintln(os.Stderr, "  diting serve                     # 引擎 Web 控制台（跨平台）")
	fmt.Fprintln(os.Stderr, "  go test ./internal/...           # 服务层 / 存储层 / 引擎壳测试")
	os.Exit(1)
}
