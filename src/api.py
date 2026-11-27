"""接口适配层（ClawHunt #3025 样品，任务编码 S2-IAM-030）。

把 IamService 映射为约定接口的 (http_status, body) 返回：
  GET  /api/iam/users            -> list_users（返回两个会所的员工）
  POST /api/iam/users            -> invite_user（邀请返回 201）
  POST /api/iam/roles/assign    -> assign_role
  POST /api/iam/roles/revoke    -> revoke_role
  POST /api/iam/users/{id}/deactivate -> deactivate_user

相关代码未合并时按本单矩阵用 fixture 构造（见 tests/conftest.py）；
真实对接点与桩说明见 stubs.py。
"""

from __future__ import annotations

from datetime import datetime

from src.iam import Actor, IamService


def handle_list_users(service: IamService, actor: Actor) -> tuple[int, dict]:
    return service.list_users(actor)


def handle_invite_user(
    service: IamService, actor: Actor, name: str, site: str
) -> tuple[int, dict]:
    return service.invite_user(actor, name, site)


def handle_assign_role(
    service: IamService,
    actor: Actor,
    target_user_id: str,
    role: str,
    now: datetime | None = None,
) -> tuple[int, dict]:
    return service.assign_role(actor, target_user_id, role, now=now)


def handle_revoke_role(
    service: IamService, actor: Actor, target_user_id: str, role: str
) -> tuple[int, dict]:
    return service.revoke_role(actor, target_user_id, role)


def handle_deactivate_user(
    service: IamService, actor: Actor, target_user_id: str
) -> tuple[int, dict]:
    return service.deactivate_user(actor, target_user_id)
