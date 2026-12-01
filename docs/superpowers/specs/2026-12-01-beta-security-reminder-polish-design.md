# Beta 安全与提醒完善（方案 A）

日期：2026-12-01  
分支：`beta`  
状态：已批准

## 目标

在不扩大到「整仓重做」的前提下，修复已知标准库漏洞，并补齐到期提醒与生命周期筛选的可靠性/一致性。

## 范围

### 纳入

1. **Go 工具链升至 1.26.11**（同小版本线，不上 1.27）
   - `go.mod`、`Dockerfile`、release 硬编码、`CONTRIBUTING` / 开发与部署文档、`CHANGELOG` 未发布条目
   - 验收：`govulncheck ./...` 对标准库 GO-2026-6859 不再报受影响

2. **提醒可靠性**
   - 发送前占位去重，避免「Telegram 已发出、落库失败」导致下一分钟重复推送
   - 发送失败进入冷却（约 15–30 分钟），冷却期内不再对同一 `(account, expires_at, reminder_days, chat_id)` 重试
   - 回归测试覆盖：落库失败不重复发；冷却期内不重试

3. **生命周期边界对齐**
   - `accountLifecycleState` 与 `deliverAccountReminders` 统一用 `!now.Before(threshold)`
   - 精确到提醒窗口/到期瞬间时，UI 状态与 Telegram 触发一致

4. **生命周期筛选真正过滤站点卡片**
   - `#account-lifecycle-filter` 变更时，除刷新顶部 pill 外，按账号生命周期隐藏无匹配站点
   - 与搜索框叠加

5. **文档**
   - 纠正 USAGE 等处「流量重置跟面板 IANA 时区」的误导，与 phase1「进程 `time.Local`」一致

### 明确不做

- 日期到期改为「当天结束」语义
- 续期历史页、提醒历史大改版
- Issue #111（PSL Cloudflare zone）
- 升 Go 1.27、依赖大扫除、整体 UI 重设计

## 设计要点

### 提醒占位

在调用 Telegram `sendMessage` 之前，对目标投递键写入可区分状态的占用记录（例如 delivery 表或 attempt=`pending`/`reserved`）。成功后标记 `sent`；若发送失败则删除占用或标记 `failed` 并记录冷却截止时间。下一轮调度：

- 已有有效 `sent` / 占用中 → 跳过
- 处于失败冷却 → 跳过
- 冷却结束 → 允许再试

保持现有 snooze 清 deliveries 再武装的行为不变。

### 生命周期

将 `now.After(threshold)` 改为与投递一致的 `!now.Before(threshold)`（或等价比较），并补单元测试固定「阈值时刻」行为。

### 前端筛选

在现有 `filterSiteCards` / 站点渲染路径上增加 lifecycle 条件：站点至少有一个账号匹配所选状态才显示。空筛选 = 全部。

## 验收

- 相关 Go 测试通过
- `govulncheck` 无 GO-2026-6859
- 手动/自动化确认生命周期筛选隐藏无关站点
- 文档与 CHANGELOG 未发布段已更新
