// Package testutil 提供桌面端测试用的**跨平台假进程**。
//
// 背景：这些测试原本拿 Windows 的 `cmd /c ...` 当假 Python 子进程。在 macOS /
// Linux 上 exec.Command("cmd") 直接 ENOENT，于是 Runner.Start 返回
// `启动扫描失败: exec: "cmd": executable file not found in $PATH` ——
// 「同源 Origin 应 200」这类安全回归断言拿到 500，整组用例在非 Windows 平台
// 形同虚设（或被 isWindows() 跳过，等于没测）。
//
// 替代方案零外部依赖、三平台一致：把**测试二进制自身**当假进程。
//   - `-test.run=^$` 匹配不到任何用例 → 立即成功退出（等价 exit 0）
//   - helper 用例按环境变量睡住 → 供「长跑进程 / kill 树」类用例使用
package testutil

import (
	"os"
	"os/exec"
	"time"
)

const (
	// SleepEnv 命中时测试二进制进入 helper 分支睡住，供长跑进程用例使用。
	SleepEnv = "DITING_TEST_SLEEP_HELPER"
	// SleepHelperTest 是 helper 用例名：-test.run 只跑它，跑完就睡。
	SleepHelperTest = "TestSleepHelperProcess"
)

// self 取当前测试二进制路径（go test 会把它放在临时构建目录里）。
func self() string {
	if exe, err := os.Executable(); err == nil {
		return exe
	}
	return os.Args[0]
}

// ExitZero 返回一个立即成功退出的假进程（测试二进制跑一个不存在的用例）。
func ExitZero() *exec.Cmd {
	return exec.Command(self(), "-test.run=^$")
}

// Sleep 返回一个睡住的假进程，由父进程 kill。
// 包内需要有 `func TestSleepHelperProcess(t *testing.T) { testutil.MaybeSleepHelper() }`。
func Sleep() *exec.Cmd {
	c := exec.Command(self(), "-test.run=^"+SleepHelperTest+"$")
	c.Env = append(os.Environ(), SleepEnv+"=1")
	return c
}

// MaybeSleepHelper 在 helper 用例里调用：环境变量命中就睡 60 秒再退出。
// 正常 `go test` 跑完整套件时环境变量不存在，本函数立即返回，用例 PASS。
func MaybeSleepHelper() {
	if os.Getenv(SleepEnv) != "1" {
		return
	}
	time.Sleep(60 * time.Second)
	os.Exit(0)
}
