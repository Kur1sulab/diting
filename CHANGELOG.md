# 更新日志

版本号按 [语义化版本](https://semver.org/lang/zh-CN/)：修 bug 走 patch，加能力走 minor，
输出格式或产物契约不兼容才走 major。

> 本文件自 v4.0.4 起维护；更早的版本沿革见 `git log` 与 GitHub Releases。

## v4.4.0 — 2026-12-04

### 新增 · 浅色档（纸本）与深/浅切换

那只翅膀本来就是蚀刻版画，版画的原生载体是纸——所以浅色档不是把深色反相，是回到它印在纸上的样子。

- 纸 `#f6f4ef`、墨 `#12141a`、线 `rgba(18,20,26,.16)`、主色 `#1e05e6`；
- 套色在纸上从 `screen` 换成 `multiply`（纸上叠印是减法），透明度 `.22`；刻线改黑 7%；
- 没有阴影：纸上没有投影，层级只用线与间距；
- 顶栏加 1px 边框的两态开关（深/浅），localStorage 记忆，默认仍是深色；
- 对比度实测：墨 16.75:1、次级 7.49:1、小字 5.12:1。

补一个 `theme.test.js`（node --test）盯住两态切换与存储键，防止以后只改了一半。
## v4.3.0 — 2026-12-04

### 变更 · 控制台按 logo 视觉语言重设计（读图得来的构造规则）

把整只翅膀当参照逐像素量了一遍，得到 7 条构造规则（落在 `engine-go/serve/web/BRAND-LANGUAGE.md`），
再按规则重排控制台，而不是换一套色：

- 形 = 两条刃口夹出来的空：面板不填色、不描四边，每节只给一条通栏 1px 上沿，左端 28px 走蓝；
- 羽片定距、只有长度在变：行高 34 / 表头 28 / 控件 34 / 节距 20，等级只走字号字重，不加阴影；
- 刻线沿羽片衰减：网点只落留白与空态，mask 收尾，实测 3% 左右的着墨；
- 套色不对称：红在外且宽、绿在内且细（约 2.5:1），字标两层偏移按这个重量比给，不是对称描边；
- 黑是纸：面板与底色同值，只靠刃口分开，不再靠"面板比背景浅"；
- 全图静止：删掉所有过渡与数字淡入，只留字标套色 1px→2px 的 600ms 回位。

取材自原图实采样（纸 `#0b0d12`、蓝 `#0d00e6`、绿 `#3a6d0d`、红 `#6c080d`、叠印 `#8b6a09`），
Hermes 那三支霓虹色已全部退场。字段、密度、功能一个没动。
## v4.2.0 — 2026-12-04

### 新增 · `subdomain --verify` 存活验证

证书日志（crt.sh / certspotter）给的是历史域名，里面大量早就没了。此前只收集不验证，
等于把「证书里出现过」当成「现在还在」。

- `--verify`：对域名做 DNS 解析（A/AAAA 任一成功即 alive）；`--verify-http` 再对 alive 的做 HEAD
  （3s 超时、失败降级 GET、不跟超过 3 层重定向），记 http_status；
- 只有 405/501（服务不认 HEAD）才补 GET，其余 4xx/5xx 是真实响应，不再白打一次目标（Go 与 Python 同判据）；
- 报告里区分「证据里的历史域名（未验证）」与「已验证存活」，给 total / alive / dead 三个计数；
- 不开 `--verify` 时行为与之前完全一致；并发上限 32，`--timeout` 可控。

### 变更 · 控制台改为 Wing 设计语言（品牌位=字标，不搬别人的标志）

- 三档底色 / 三档文字 / 1px 线 / 圆角 2-6-10 / 数字等宽 tabular-nums / 状态按「点·沿·虚线」收敛；
- 品牌位是 `DITING` 字标 + 1px 套色微偏（绿 +1px、红 −1px，`opacity .18`，悬停 2px 回位），
  **没有**把 Hermes 的翅膀搬进来——借用的是手法，不是图形；
- 新增 `serve/brand_test.go` 反向断言：不许出现 `wing.svg` / `--wing-mask`，且必须存在 `.brand-word`。
## v4.1.0 — 2026-12-04

### 新增 · POC 只读硬化（Go 与 Python 同一套判据）

产品铁律是「引擎只读」，但 POC 引擎此前按模板 Method 直发，YAML 写个 `method: POST`
就能让引擎对目标写数据——11-30 评审点名的口子，本轮在两侧一起收掉。

- **判据**：默认只发 GET / HEAD / OPTIONS；写方法必须两处同时声明——模板该请求
  `allow_mutating: true`，命令行 `--allow-mutating`。缺一侧仍按只读拒绝，错误信息写明缺哪侧。
- **预检先于网络**：整份模板先全量校验，任何一条越权就一条请求都不发。
- **两侧对齐**：Go 侧 `engine-go/poc` 新增 `CheckMethod` / `CheckTemplate` 与
  `--allow-mutating`；Python 侧 `poc_engine.check_methods()` 同语义，`diting.py poc`
  也加了 `--allow-mutating`。`docs/PARITY.md` 该行从「有意偏差」改为「一致」。
- **退出码变化**：模板被拒或读不出时退出码由 0 改为 1（命中与否仍不改退出码），
  脚本调用方需知悉。
- **测试**：`engine-go/poc` 14 例（新增 9）、CLI 门面 4 断言、
  `tests/test_poc_readonly.py` 6 例（含「拒绝时 fetch 一次都没被调用」）；Python 全量 84 passed。
## v4.0.6 — 2026-12-03

### 修复 · 桌面壳测试跨平台（两条安全回归在非 Windows 平台形同虚设）

`Server` 层的 CSRF/Origin 校验与证据包超限两组回归用例，把 Windows 的
`cmd /c ...` 当假进程写死在 `newTestHandler` 里。macOS / Linux 上 `exec` 直接
ENOENT（`exec: "cmd": executable file not found in $PATH`），同源请求拿到 500，
用例红 —— 等于这两条安全断言只在 Windows 才真正跑过。

- 新增 `internal/testutil`：拿**测试二进制自身**当假进程（`-test.run=^$` 立即成功退出；
  helper 用例按环境变量睡住，供 Stop / kill 树用例使用），零外部依赖、三平台一致。
- `Runner.Start` 尊重 seam 预设的 `c.Env`：原来无条件 `append(os.Environ(), …)` 会把
  注入的「睡住 / 退出」标记整个丢掉，只在末尾追加 `PYTHONUTF8` / `PYTHONIOENCODING`。
- `TestStartStopStubProcess` 的 Stop 循环接受 `ErrNotRunning`（与
  `TestStopAfterProcessExitIsIdempotent` 一致的幂等语义）；旧写法靠 Windows 上的
  时序侥幸通过，换平台即翻车。
- `desktop.go` / `main.go` 补 `//go:build windows`（user32/kernel32 + WebView2 本就
  Windows-only），并加非 Windows 占位入口：`go build ./...` 不再报
  「build constraints exclude all Go files」，而是给出跨平台替代命令。

## v4.0.5 — 2026-12-03

### 新增 · 暴露面答复卡与可复核证据账本

任务终态现在会把目标、时间戳、产物路径和产物 SHA-256 写入持久账本，并支持读回校验；控制台首屏只从账本回答三层暴露面（已确认、当前可达、被动待确认），逐条记录可回溯到目击证据，重新生成仅追加只读回答。

## v4.0.4 — 2026-11-23

### 新增 · WAF / bot 指纹作为资产属性（总纲 3 P1）

「被拦」和「不存在」终于是两件事。以前目标前面挡着 WAF 时，扫描把它当成站点挂了 ——
漏报就这样被写进报告。现在每个存活资产都带上 `http.waf` 属性：

```json
{"vendor": "cloudflare", "confidence": "high", "challenge": "js_challenge",
 "evidence": ["header:cf-ray=8f2a…", "cookie:__cf_bm"]}
```

- **离线指纹库**：Cloudflare / Akamai / F5 / Imperva / 阿里云 / 腾讯云 / 长亭雷池 / 安全狗 /
  360 / AWS / ModSecurity / 瑞数 / 顶象 / 极验，共 24 条 fixture（16 正例 + 8 条误报陷阱）。
- **置信度是算出来的不是拍的**：强特征 ≥2 或「1 强 + 2 弱」才是 high；单强特征最高 medium；
  单弱特征 low；无特征直接不发属性（`http.waf == null` 表示"探过、没 WAF"，与"没探活"区分开）。
- **三道误报闸门**：大页面正文（>8KB 且 200）不算证据；通用兜底要求拦截状态码 + 拦截页文案
  同时成立；`202 Accepted` 不再被判成瑞数。

### 新增 · 域名汇洞（typosquat）

七类变异（同形/插字/删字/换位/连字符/TLD 替换/键盘邻近）+ DNS 存活判定 + 台账增量续跑；
`--export-ioc` 直接导出心之壁可导入的 IOC，打通总纲第 7 节情报闭环。
判活失败不再落库抬分，下一轮无条件重查 —— 「查不到」不等于「不存在」。

### 新增 · 邮件认证体检（mailauth）

DMARC 策略与对齐、SPF 展开（含 include 递归与 10 次 DNS 查询上限）、DKIM 选择器探测、BIMI。

### 新增 · 控制台覆盖面页

把「哪些能力还没跑」直接摆到界面上，不再靠人记 —— 没跑的能力和跑过没命中的能力是两回事。

### 变更 · 视觉层

控制台接入 AR TEX 视觉层，默认主题改为深色毛玻璃。

## v4.0.0 — 2026-11-19

更名 八咫 Yata → 谛听 Diting（仓库 `Kur1sulab/diting`，旧地址重定向）。
