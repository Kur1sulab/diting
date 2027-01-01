//go:build !windows

package serve

import "os"

// karaPathNlink 读取 Unix 的硬链接计数（Stat_t.Nlink）。
func karaPathNlink(path string) (uint64, bool) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, false
	}
	return karaFileNlink(info)
}
