# 并发鉴权状态不一致 — 回归测试 + 诊断改进

## 背景与根因分析

线上症状：同一账号两处同时操作 → 一边刷新登录态、另一边改角色/停用 → 接口在 401/403 之间跳动，旧凭证短暂可用，日志串不起链路。

映射到代码中的具体缺陷：

| 症状 | 代码位置 | 根因 |
|---|---|---|
| 两处同时刷新 → 来回跳 401 | `auth/service.go:286-291` | refresh token 轮换机制：第二个客户端用已消费的 token → 触发 family 整体撤销 |
| 改了角色不立刻生效 | `auth/service.go:15new57` | 角色嵌在 JWT 里（15 分钟有效），只有 refresh 时才从 DB 重新拉取 |
| 停用账号旧 token 仍可用 | `user/model.go` + `auth/service.go:297-306` | **无 `is_active` 字段**，无法停用；refresh 时也不检查用户状态 |
| 旧凭证短暂可用 | `auth/middleware.go:42-48` | JWT 无状态，无法服务端撤销，access token 在过期前始终有效（设计如此） |
| 日志串不起来 | `auth/middleware.go:24-48` | auth 中间件直接 `c.JSON` 返回错误，绕过了 `ErrorHandler`，响应体无 `request_id` |
| 401 与 403 跳动 | 上述全部 | 角色过期→RBAC 返回 403；refresh 后拿到新角色→200；再被 revoke→401 |

## 改动范围

### 原则
- **不改现有错误响应体格式** — 现有中间件/测试里 `assert.JSONEq` 全部保留
- **不改现有 `c.Error()` + `ErrorHandler` 约定** — RBAC 等中间件原样不动
- **诊断信息走 HTTP 响应头** — 纯增量，不破坏任何已有消费者

---

### Step 1: 用户模型加 `is_active` 字段

> 没有此字段就无法测试"停用"场景，这是回归测试的前提。

**1.1 新建迁移** `migrations/20260614000000_add_user_is_active.up.sql`
```sql
ALTER TABLE users ADD COLUMN is_active BOOLEAN NOT NULL DEFAULT TRUE;
CREATE INDEX idx_users_is_active ON users(is_active);
```
**1.2 新建迁移** `migrations/20260614000000_add_user_is_active.down.sql`
```sql
DROP INDEX IF EXISTS idx_users_is_active;
ALTER TABLE users DROP COLUMN is_active;
```

**1.3 修改** `internal/user/model.go`
- `User` 结构体加 `IsActive bool \`gorm:"default:true;not null" json:"is_active"\``

**1.4 修改** `internal/user/repository.go`
- 新增方法 `SetActiveStatus(ctx, userID uint, active bool) error`
- `Update` 方法的 `Select(...)` 加上 `"is_active"` 以便后续通过 API 管理

**1.5 修改** `internal/user/dto.go`
- `UserResponse` 加 `IsActive bool \`json:"is_active"\``
- `ToUserResponse` 映射该字段

### Step 2: Refresh 时检查用户是否被停用

**2.1 修改** `internal/auth/service.go`
- 新增 `var ErrAccountDisabled = errors.New("account disabled")`
- `RefreshAccessToken` 在获取用户后（line 297-305）增加 `is_active` 检查：

```go
// 在 SELECT 中加上 is_active
type userModel struct {
    ID       uint
    Email    string
    Name     string
    IsActive bool  // 新增
}
// ...
if !user.IsActive {
    return nil, ErrAccountDisabled
}
```

**2.2 修改** `internal/user/handler.go` → `RefreshToken` 方法
- 增加 `errors.Is(err, auth.ErrAccountDisabled)` 分支 → 返回 401 + `"Account has been disabled"`

### Step 3: 诊断响应头（纯增量，不改 body）

**3.1 修改** `internal/auth/middleware.go`

在每个鉴权失败分支，**写响应体之前**加两个 header：

| Header | 含义 | 值 |
|---|---|---|
| `X-Request-ID` | 请求关联 ID | 从 `c.Get("request_id")` 取（Logger 中间件已设置） |
| `X-Auth-Reason` | 机器可读失败原因 | `missing_header` / `invalid_header_format` / `invalid_token` |

示例改动（仅加 header，body 不变）：
```go
requestID, _ := c.Get("request_id")
if rid, ok := requestID.(string); ok {
    c.Header("X-Request-ID", rid)
}
c.Header("X-Auth-Reason", "invalid_token")
// 原有 body 不变
c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired token"})
```

### Step 4: 更新现有中间件测试

**4.1 修改** `internal/auth/middleware_test.go`
- 现有 `assert.JSONEq` 断言 **全部保留**（body 格式不变）
- 新增断言：验证 `X-Request-ID` 和 `X-Auth-Reason` 响应头存在且值正确

### Step 5: 新建并发鉴权回归测试文件

**新建** `tests/concurrent_auth_test.go`

| # | 测试函数 | 覆盖场景 | 核心断言 |
|---|---|---|---|
| 1 | `TestConcurrentRefresh_ReuseDetection` | 两个客户端共享同一 token family，先后刷新 | 第二个触发 `ErrTokenReuse`，整个 family 被撤销 |
| 2 | `TestConcurrentRefresh_StaleTokenAfterRotation` | 客户端 A 刷新后，客户端 B 用旧 refresh token | B 被拒绝（token reuse），不会被误判为"未登录" |
| 3 | `TestRoleChange_ReflectedAfterRefresh` | DB 中角色变更 → refresh → 新 JWT | 新 access token 的 roles claim 反映 DB 最新状态 |
| 4 | `TestRoleChange_OldJWTRetainsStaleRoles` | 角色变更后，旧 access token 仍有效 | 旧 token 的角色仍是签发时的快照（设计如此，明确断言） |
| 5 | `TestDisabledUser_RefreshRejected` | 用户被停用 → 尝试 refresh | 返回 401（非 500），明确 "account disabled" |
| 6 | `TestDisabledUser_AccessTokenValidUntilExpiry` | 停用后，未过期的 access token 仍可访问 | 返回 200（stateless JWT 设计如此） |
| 7 | `TestRequestID_InAuthErrorResponses` | 各种鉴权失败场景 | 响应体或 `X-Request-ID` header 中能找到 request ID |
| 8 | `TestAuthReason_DiagnosticHeader` | 每种 auth 失败类型 | `X-Auth-Reason` header 值与失败类型对应 |
| 9 | `TestRevokeAllTokens_RefreshFails` | 管理员撤销所有 token → 用户 refresh | refresh 失败，返回 401 |
| 10 | `TestRoleRemoval_AdminLosesAccess` | admin 角色被移除 → refresh → 访问 admin 接口 | refresh 成功但新 token 无 admin 角色 → admin 接口返回 403 |

**测试基础设施**：复用 `tests/handler_test.go` 中的 `setupTestRouter` + `createTestSchema`，在 `testUser` 结构体中补上 `IsActive` 字段。

### Step 6: 确保现有测试不受影响

- `go test ./...` 全量跑通
- 所有现有 `assert.JSONEq` 断言不变
- `testUser` 结构体（`service_refresh_test.go`）补 `IsActive` 字段

---

## 不做的事情（明确排除）

- ❌ 不加"停用/启用用户"的 API 端点 — 测试中直接通过 DB 操作
- ❌ 不改 RBAC 中间件的错误格式 — 保持 `c.JSON(status, apiError)` 现状
- ❌ 不做 access token 服务端撤销 — 这是 stateless JWT 的固有特性，测试中断言此行为即可
- ❌ 不加 trace/span ID — 用 `X-Request-ID` + `X-Auth-Reason` header 已足够排障
