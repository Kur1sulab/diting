// diting 根目录兼容入口：逻辑已迁至 cli + cmd/diting/main.go，
// 此薄壳保留是为了旧验收命令 `go build -o diting.exe .`（engine-go 根）继续可用。
// 两个入口产出的二进制行为完全一致。
package main

import (
	"os"

	"github.com/Kur1sulab/diting/engine-go/cli"
	"github.com/Kur1sulab/diting/engine-go/serve"
)

func main() {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "serve" {
		os.Exit(serve.Run(args[1:]))
	}
	os.Exit(cli.Run(args))
}
