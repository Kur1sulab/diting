//go:build windows

package serve

import (
	"os"
	"syscall"
)

// karaPathNlink 读取 Windows 的硬链接计数：FileInfo.Sys() 是
// Win32FileAttributeData（没有 Nlink 字段），只能先拿句柄再
// GetFileInformationByHandle 读 NumberOfLinks。
func karaPathNlink(path string) (uint64, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err != nil {
		return 0, false
	}
	return uint64(info.NumberOfLinks), true
}
