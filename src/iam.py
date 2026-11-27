"""系统管理员（sys_admin）权限回归服务本体（ClawHunt #3025 样品）。

任务编码 S2-IAM-030：为内置角色 sys_admin（系统管理员，org 级）编写
权限回归测试，使用 require_permission 依赖、探针路由、权限点注册表、
role_matrix.yml 种子与真实的员工管理和角色分配接口。

规则（全部来自本单描述与验收标准）：
  - 允许项（期望 200）：iam.user.read、iam.user.manage、iam.role.assign、
    sys.config.manage、audit.log.read（范围 org）。
  - 真实接口：GET /api/iam/users 返回两个会所的员工；
    POST /api/iam/users 邀请返回 201。
  - 禁止项（期望 403）：除上述 5 个以外的全部 31 个权限点，重点断言
    crm. / opp. / lead. 开头的 14 个业务权限点（职责分离）。
  - 防越权：甲给自己授予任何角色返回 403（self_assignment_forbidden）；
    甲停用自己返回 403；令牌 amr 不含 otp 或二次验证超过 5 分钟时，
    授予他人 sys_admin 返回 401（step_up_required）；
    乙被停用后甲成为唯一系统管理员，此时撤销甲的 sys_admin 返回 409。
  - 参数化生成用例，失败信息打印角色、权限点、期望与实际状态码。

只用虚构测试数据，不含任何真实个人信息或企业信息。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

ERROR_PERMISSION_DENIED = "permission_denied"
ERROR_SELF_ASSIGNMENT = "self_assignment_forbidden"
ERROR_SELF_DEACTIVATION = "self_deactivation_forbidden"
ERROR_STEP_UP_REQUIRED = "step_up_required"
ERROR_SOLE_SYS_ADMIN = "sole_sys_admin_required"

ROLE_SYS_ADMIN = "sys_admin"
STEP_UP_WINDOW = timedelta(minutes=5)

MATRIX_PATH = Path(__file__).resolve().parent / "role_matrix.yml"


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class User:
    user_id: str
    name: str
    site: str  # 会所 A 或会所 B
    roles: set[str] = field(default_factory=set)
    totp_enabled: bool = False
    active: bool = True


@dataclass
class Actor:
    """调用方身份：用户 + 令牌 amr + 二次验证时间。"""

    user_id: str
    roles: set[str] = field(default_factory=set)
    amr: list[str] = field(default_factory=list)
    step_up_at: datetime | None = None


def load_matrix(path: Path = MATRIX_PATH) -> dict:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


class IamService:
    """内存版 IAM 服务：权限探针、员工管理、角色分配与防越权。"""

    def __init__(self, matrix: dict | None = None):
        self.matrix = matrix or load_matrix()
        self.registry: list[dict] = self.matrix["registry"]
        self.role_permissions: dict[str, set[str]] = {
            role: set(spec.get("permissions") or [])
            for role, spec in self.matrix["roles"].items()
        }
        # 虚构集团 1 个、会所 A 与 B；系统管理员甲、乙各 1 名（均已开启 TOTP），另有普通员工 2 名。
        self.users: dict[str, User] = {
            "jia": User("jia", "系统管理测试员甲", "会所A", {"sys_admin"}, True),
            "yi": User("yi", "系统管理测试员乙", "会所B", {"sys_admin"}, True),
            "staff-a": User("staff-a", "普通员工甲", "会所A", {"staff"}, False),
            "staff-b": User("staff-b", "普通员工乙", "会所B", {"staff"}, False),
        }

    # -- 权限探针 ---------------------------------------------------------
    def allowed_permissions(self, role: str) -> set[str]:
        return set(self.role_permissions.get(role, set()))

    def check_permission(self, actor: Actor, permission: str) -> tuple[int, dict]:
        """require_permission 依赖的探针：返回 (http_status, body)。

        失败信息打印角色、权限点、期望与实际状态码。
        """
        perms: set[str] = set()
        for role in actor.roles:
            perms |= self.allowed_permissions(role)
        if permission in perms:
            return 200, {"allowed": True, "permission": permission, "roles": sorted(actor.roles)}
        return 403, {
            "allowed": False,
            "error_code": ERROR_PERMISSION_DENIED,
            "role": sorted(actor.roles),
            "permission": permission,
            "expected_status": 200,
            "actual_status": 403,
        }

    # -- 真实接口：员工管理 ------------------------------------------------
    def list_users(self, actor: Actor) -> tuple[int, dict]:
        status, body = self.check_permission(actor, "iam.user.read")
        if status != 200:
            return status, body
        employees = [
            {"user_id": u.user_id, "name": u.name, "site": u.site, "roles": sorted(u.roles)}
            for u in self.users.values()
            if u.active
        ]
        return 200, {"employees": employees, "sites": ["会所A", "会所B"]}

    def invite_user(self, actor: Actor, name: str, site: str) -> tuple[int, dict]:
        status, body = self.check_permission(actor, "iam.user.manage")
        if status != 200:
            return status, body
        new_id = "invited-%d" % (len(self.users) + 1)
        self.users[new_id] = User(new_id, name, site, {"staff"}, False)
        return 201, {"user_id": new_id, "name": name, "site": site}

    # -- 防越权：角色分配与停用 --------------------------------------------
    def _has_fresh_step_up(self, actor: Actor, now: datetime | None = None) -> bool:
        if "otp" not in actor.amr:
            return False
        if actor.step_up_at is None:
            return False
        now = now or _now()
        return now - actor.step_up_at <= STEP_UP_WINDOW

    def assign_role(
        self, actor: Actor, target_user_id: str, role: str, now: datetime | None = None
    ) -> tuple[int, dict]:
        if actor.user_id == target_user_id:
            return 403, {
                "error_code": ERROR_SELF_ASSIGNMENT,
                "role": sorted(actor.roles),
                "permission": "iam.role.assign",
                "expected_status": 200,
                "actual_status": 403,
            }
        if role == ROLE_SYS_ADMIN and not self._has_fresh_step_up(actor, now):
            return 401, {
                "error_code": ERROR_STEP_UP_REQUIRED,
                "role": sorted(actor.roles),
                "permission": "iam.role.assign",
                "expected_status": 200,
                "actual_status": 401,
            }
        status, body = self.check_permission(actor, "iam.role.assign")
        if status != 200:
            return status, body
        target = self.users.get(target_user_id)
        if target is None:
            return 404, {"error_code": "user_not_found"}
        target.roles.add(role)
        return 200, {"user_id": target_user_id, "roles": sorted(target.roles)}

    def deactivate_user(self, actor: Actor, target_user_id: str) -> tuple[int, dict]:
        if actor.user_id == target_user_id:
            return 403, {
                "error_code": ERROR_SELF_DEACTIVATION,
                "role": sorted(actor.roles),
                "permission": "iam.user.manage",
                "expected_status": 200,
                "actual_status": 403,
            }
        status, body = self.check_permission(actor, "iam.user.manage")
        if status != 200:
            return status, body
        target = self.users.get(target_user_id)
        if target is None:
            return 404, {"error_code": "user_not_found"}
        target.active = False
        return 200, {"user_id": target_user_id, "active": False}

    def revoke_role(
        self, actor: Actor, target_user_id: str, role: str
    ) -> tuple[int, dict]:
        status, body = self.check_permission(actor, "iam.role.assign")
        if status != 200:
            return status, body
        target = self.users.get(target_user_id)
        if target is None:
            return 404, {"error_code": "user_not_found"}
        if role == ROLE_SYS_ADMIN:
            others = [
                u for u in self.users.values()
                if u.user_id != target_user_id and u.active and ROLE_SYS_ADMIN in u.roles
            ]
            if not others:
                return 409, {
                    "error_code": ERROR_SOLE_SYS_ADMIN,
                    "role": sorted(actor.roles),
                    "permission": "iam.role.assign",
                    "expected_status": 200,
                    "actual_status": 409,
                }
        target.roles.discard(role)
        return 200, {"user_id": target_user_id, "roles": sorted(target.roles)}

    def sys_admin_actor(self, user_id: str, step_up_at: datetime | None = None) -> Actor:
        user = self.users[user_id]
        return Actor(
            user_id=user_id,
            roles=set(user.roles),
            amr=["otp"] if user.totp_enabled else [],
            step_up_at=step_up_at,
        )
