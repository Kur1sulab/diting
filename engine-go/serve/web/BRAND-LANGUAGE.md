# JIANWEI · 界面视觉契约

产品展示名：**见微 / JIANWEI**。技术字段仍保留 `diting`（`/api/env.name`、`DITING_*` 环境变量、旧数据目录）作为兼容层；界面品牌位只出现产品自己的文本字标。

## 颜色与结构

- 两套主题：`dark`（默认，纯底 `#0F1217`）与 `light`（纯底 `#F6F7F9`）。首帧由 `<head>` 内联脚本读取 `jianwei:theme` 与迁移标记 `jianwei:theme.v2`，在样式表之前写入 `data-theme`，不闪色。
- 令牌固定：`--glass-bg`、`--glass-panel`、`--glass-panel-strong`、`--glass-panel-solid`、`--glass-line`、`--glass-line-strong`、`--glass-text`、`--glass-muted`、`--glass-faint`、`--glass-accent`、`--glass-accent-hover`、`--glass-inverse-text`。面板不透明度 .86 / .94，正文 `#F4F6FA` / `#111827`，次级文字 `#BAC2CF` / `#4B5563`，弱文字 `#8E97A6` / `#5B6472`，保证正文与次级文字在面板上达到 WCAG AA 以上。
- 面板：半透明玻璃 + `backdrop-filter: blur(20px)` + 1px inset 高光 + 细描边，圆角 16px；控件 10px；标签 8px。无模糊或 `prefers-reduced-transparency: reduce` 时回退到实色 `--glass-panel-solid`（回退块在 light 主题之后）。
- 排版：正文 15px / 行高 1.6，小字令牌 `--text-xs` 12px、`--text-sm` 14px；字面字号不小于 12px；错误态（`.empty-state.timeline-error`）走实色面 + 红边，空态说明 14px 正文色，缺失目击原因 14px。
- 禁止渐变装饰、发光阴影、外部字体 CDN；状态色只用于圆点、1px 边缘和短标签。

## 品牌与数据

- 品牌位是纯文本 `JIANWEI` 与 `见微`，不引用其他产品的图形资产，也不使用文字偏移伪元素。
- 时间线区域从 `GET /api/timeline` 读取 `{product, generated_at, entries[]}`，逐条显示 `asset_key`、`first_seen`、`last_seen`、`change_kind` 与 `evidence_ids`，并提供加载、空态与错误态。
- `/api/env` 保留 `name: "diting"`，新增只读展示字段 `product: "jianwei"` 与 `display_name: "见微"`。
