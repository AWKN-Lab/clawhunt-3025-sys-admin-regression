"""接口桩与真实对接点说明（ClawHunt #3025 样品，任务编码 S2-IAM-030）。

本样品是内存实现：权限探针、员工管理、角色分配都在 src/iam.py 内完成，
不依赖任何真实后端。接入真实系统时，按下表替换桩：

  - require_permission 依赖：FastAPI 依赖项，读角色矩阵种子
    role_matrix.yml；真实实现应从权限点注册表读 36 个权限点。
  - TOTP 二次验证：令牌 amr 含 otp 且 step_up_at 在 5 分钟内才放行
    sys_admin 授予；真实实现应校验 TOTP 会话的签发时间。
  - 员工管理接口：GET /api/iam/users 与 POST /api/iam/users；
    真实实现应返回两个会所的员工、邀请返回 201。
  - 角色分配接口：POST /api/iam/roles/assign 与 revoke；
    真实实现须保留 self_assignment_forbidden（403）、
    step_up_required（401）、sole_sys_admin_required（409）三个错误码。
  - 审计日志：每次角色授予/撤销/停用写一条含操作人、前后状态的记录；
    本样品未内置审计写盘，接入 S2-AUDIT 时补。

依赖其他工单的接口时，用接口桩或 mock 先行，并在 README 写明对接点。
"""

from __future__ import annotations


class TotpStub:
    """TOTP 二次验证桩：verify 成功即签发 step_up_at（调用方传入时间）。"""

    @staticmethod
    def verify(user_id: str, code: str) -> bool:
        return code == "000000"


class AuditStub:
    """审计日志桩：内存记录每次角色变更。"""

    def __init__(self) -> None:
        self.entries: list[dict] = []

    def record(self, actor_id: str, action: str, target_id: str, detail: dict) -> None:
        self.entries.append(
            {"actor": actor_id, "action": action, "target": target_id, "detail": detail}
        )
