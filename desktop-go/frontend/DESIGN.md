# Jianwei Desktop · Apple Glass

桌面壳（`desktop-go/frontend`）的第二套已交付 WebView 入口与 `engine-go/serve/web` 共用同一份 Jianwei / 见微 Apple Glass 视觉契约：纯背景、克制的半透明玻璃面板、`backdrop-filter: blur(20px)`、暗/浅双主题、固定 16px 桌面密度。可读性收敛：面板不透明度过半（.86 / .94），无模糊或减少透明时回退到实色面；正文 15px / 行高 1.6，次级文字不低于 12px，错误与空态用正文级字号与对比度。纯本地运行，无 AI 功能、无联网模型调用、无遥测上报；数据只保存在本机。

## 品牌

- 页面标题：`见微 Jianwei · 信息收集工具`。
- 侧栏品牌位只用纯文本字标：`<span class="brand-word">JIANWEI</span>` + `<span class="brand-cn">见微</span>`，副题「本地信息收集工作台」。
- 品牌位不引用任何其他产品的图形资产，也不使用文字偏移伪元素。
- 技术字段保留 `diting`（模块名、版本技术标识、`/api/env.name`、`DITING_*` 与旧数据目录）作为兼容层；「关于」页把「见微 Jianwei · 信息收集工具」作为产品名，「diting」标注为技术标识。

## 视觉令牌

全部颜色只在 `css/tokens.css`；`css/app.css` 只写 `var()`，禁止裸色值。

### 固定 Apple Glass 契约

| 令牌 | dark（默认） | light |
|---|---|---|
| `--glass-bg` | `#0F1217` | `#F6F7F9` |
| `--glass-panel` | `rgba(26,30,38,.86)` | `rgba(255,255,255,.86)` |
| `--glass-panel-strong` | `rgba(30,34,43,.94)` | `rgba(255,255,255,.96)` |
| `--glass-panel-solid` | `#1C2029` | `#FFFFFF` |
| `--glass-line` | `rgba(242,244,248,.16)` | `rgba(17,24,39,.16)` |
| `--glass-line-strong` | `rgba(242,244,248,.32)` | `rgba(17,24,39,.30)` |
| `--glass-text` | `#F4F6FA` | `#111827` |
| `--glass-muted` | `#BAC2CF` | `#4B5563` |
| `--glass-faint` | `#8E97A6` | `#5B6472` |
| `--glass-accent` | `#5AA9FF` | `#0B5CCC` |
| `--glass-accent-hover` | `#8BC4FF` | `#08479D` |
| `--glass-inverse-text` | `#FFFFFF` | `#FFFFFF` |
| `--glass-ok` | `#3DD68C` | `#0F7B4A` |
| `--glass-warn` | `#F0B54A` | `#8A5A00` |
| `--glass-danger` | `#FF6B6B` | `#B42318` |

几何：`--glass-blur: blur(20px)`、`--glass-radius-panel: 16px`、`--glass-radius-control: 10px`、`--glass-radius-tag: 8px`。

- 背景是纯色 `--glass-bg`，主区 `.content` 不铺纹理、不加背景图。
- 面板、统计卡、侧栏、顶栏、确认面板与 toast 使用半透明底 + `-webkit-backdrop-filter: blur(20px)` + `backdrop-filter: blur(20px)` + 1px 描边 + 1px inset 高光，圆角 16px；面板透明度不低于 0.8，避免正文压在近黑玻璃上。
- 实色回退：`@supports not (backdrop-filter/-webkit-backdrop-filter)` 与 `@media (prefers-reduced-transparency: reduce)` 把 `--glass-panel` / `--glass-panel-strong` 切到 `--glass-panel-solid`，回退块位于 light 主题块之后，两套主题都生效。
- 排版：正文 15px / `--leading-body: 1.6`；表格单元格保持 `--leading-ui: 1.35` 以守住 34px 行高；任何字面字号不小于 12px。空态 `.empty-hint` 用 `--glass-muted` 正文色，错误态 `.form-error` / 离线横幅 / toast 为 14px 并走实色/强面板底。
- 禁止渐变装饰、发光阴影、外部字体 CDN、外部 `url()` 资源；`box-shadow` 只允许 `none` 或 `inset ...`。
- 状态色只用于圆点、1px 边缘与短标签；运行中圆点保留 opacity 呼吸动画，`prefers-reduced-motion: reduce` 下全部动效压至 0.01ms（app.css 末尾兜底块不可移除）。

## 主题机制

- 只允许 `dark` / `light` 两档；`<html lang="zh-CN" data-theme="dark">` 为静态默认，`<meta name="color-scheme" content="dark light">`。
- CSP 为 `script-src 'self'; style-src 'self'`，禁止内联脚本与内联样式，因此首帧恢复走外部同步脚本 `js/theme-boot.js`，在 `<head>` 内位于所有样式表之前执行；`js/theme.js` 负责可见开关、持久化与打印回退。
- 存储键统一为 `jianwei:theme`，迁移标记 `jianwei:theme.v2`。首次迁移读取旧键 `diting:theme` 与桌面提案键 `recon.theme`（深/浅有效才采纳），写入新键后移除旧键并落迁移标记；此后只读新键。`localStorage` 不可用时静默回落深色，当次会话的切换仍生效。
- 顶栏 `#theme-toggle` 为两态文本开关（深色 / 浅色），点击切换并持久化，`aria-pressed` 随浅色态变化，可访问名固定为「浅色主题」。不跟随 `prefers-color-scheme`，不设第三档 `system`。

## 布局与密度

- 桌面固定 16px 密度：`--density: 16px`、`--gutter: 16px`、`--pad: 16px`；控制与行最小高度 34px（`--control-min` / `--row`）。
- 左 224px 侧栏（五项 hash 路由导航 + 品牌字标 + 后端状态灯）与右主区；主区顶栏 56px，内容区 `padding: var(--gutter)`，单视图最大 1120px。
- 窄窗 ≤760px 侧栏收成 64px 图标轨，隐藏文字与快捷键，统计卡降为两列。
- 数据表行高约 34px（上下 7px + 14px 文本 × 1.35 行高），表头 12px + 0.06em 字距；ID / 目标 / URL / 耗时 / 时间戳 / 日志等宽并 `tabular-nums`，长 token 用 `overflow-wrap: anywhere` 折行。

## 入口接线

- `index.html` 只加载 `css/tokens.css`、`css/app.css` 与同源脚本：`js/theme-boot.js`（head）、`js/api.js`、`js/theme.js`、`js/app.js` 与 `js/views/{tasks,new,detail,evidence,settings}.js`。
- 五页 hash 路由、Ctrl+1..5、Esc 两段式停止、离线横幅（`#offlineBanner`）、后端状态灯（`#backendDot` / `#backendText`）与所有既有元素 id 保持不变。
- API 契约不变：`GET /api/env`、`POST /api/scans`、`GET /api/scans`、`GET /api/scans/{id}`、`POST /api/scans/{id}/stop`、`DELETE /api/scans/{id}`、`GET /api/scans/{id}/evidence`。
- 任务数据只在会话内存（`App.targetHistory`、`App.reopenPrefill`）；主题偏好是唯一的 `localStorage` 例外。

## 测试

- `node --test desktop-go/frontend/*.test.js`：`theme.test.js` 用真实脚本核对首帧主题、旧键迁移、双向切换/持久化、存储禁用与打印回退；`glass-contract.test.js` 核对品牌、旧视觉残留、固定令牌、blur/圆角/密度、无渐变与无外链、CSP、入口与元素 id 对账；`readability.test.js` 从令牌真实合成面板并计算 WCAG 对比度（正文≥10、次级≥6、弱文字与状态色≥4.5），并核对面板不透明度、实色回退、14–16px 正文/1.6 行高、34px 桌面密度及错误/空态可读字号。
- `cd desktop-go && go test ./...`：`internal/server/frontend_glass_test.go` 从构建侧复核同一份嵌入前端的品牌、Apple Glass 令牌、主题接线与旧视觉残留。
- 构建：`cd desktop-go && GOOS=windows GOARCH=amd64 go build ./...`（`main.go` 以 `//go:embed frontend` 嵌入整个目录）。
- `git diff --check` 零空白错误。

## Do / Don't

**Do：**

- 颜色、圆角、模糊与密度一律走 `tokens.css` 的语义变量。
- 新组件沿用现有类名契约（`.panel` / `.stat-card` / `.chip` / `.btn` / `.toast` 等），动态状态走 class / data 属性。
- 保持 `theme-boot.js` 在样式表之前、`theme.js` 在 body 末尾；改主题逻辑时同步三个旧键迁移用例。
- 保留全部技术兼容字段与页面 id；改结构前先跑 id 对账。

**Don't：**

- 不加载任何额外视觉皮肤层或共享样式桥；`css/` 只有 `tokens.css` 与 `app.css`。
- 不在 `app.css` 写裸色值、渐变、发光阴影或 `url()` 外链；不在 HTML 写内联 `style` 或内联脚本。
- 不另造主题存储键，不引入 `system` 第三档。
- 不删除既有 API 封装、视图脚本或数据字段；不重建仓库根的二进制与文档。
- 不把 `diting` 技术标识改坏；用户可见品牌位只保留 `JIANWEI` / 见微。