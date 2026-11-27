"""sys_admin 权限回归测试（ClawHunt #3025 样品，任务编码 S2-IAM-030）。

参数化生成用例：5 个允许项、2 个真实接口与 31 个自动生成的禁止项全部通过；
失败信息打印角色、权限点、期望与实际状态码。

用例数：允许 5 + 真实接口 2 + 禁止 31 + 业务子集 1 + 自授 1 + 自停用 1
  + 二次验证 3 + 撤销唯一管理员 2 = 46。
"""

from __future__ import annotations

import pytest

from src import api
from src.iam import (
    ERROR_SELF_ASSIGNMENT,
    ERROR_SOLE_SYS_ADMIN,
    ERROR_STEP_UP_REQUIRED,
    Actor,
    IamService,
)

ALLOWED = [
    "iam.user.read",
    "iam.user.manage",
    "iam.role.assign",
    "sys.config.manage",
    "audit.log.read",
]

BUSINESS_PREFIXES = ("crm.", "opp.", "lead.")


def _forbidden(service: IamService) -> list[str]:
    return [
        item["name"]
        for item in service.registry
        if not item["allowed_for_sys_admin"]
    ]


def _business_subset(service: IamService) -> list[str]:
    return [
        p for p in _forbidden(service) if p.startswith(BUSINESS_PREFIXES)
    ]


@pytest.mark.parametrize("permission", ALLOWED)
def test_allowed_permissions_return_200(service, jia, permission):
    status, body = service.check_permission(jia, permission)
    assert status == 200, (
        "角色 %s 权限点 %s 期望 200 实际 %s" % (sorted(jia.roles), permission, status)
    )
    assert body["allowed"] is True


def test_real_get_users_returns_both_sites(service, jia):
    status, body = api.handle_list_users(service, jia)
    assert status == 200
    sites = {e["site"] for e in body["employees"]}
    assert sites == {"会所A", "会所B"}
    assert len(body["employees"]) == 4


def test_real_post_invite_returns_201(service, jia):
    status, body = api.handle_invite_user(service, jia, "新员工虚构", "会所A")
    assert status == 201, "邀请期望 201 实际 %s" % status
    assert body["name"] == "新员工虚构"


@pytest.mark.parametrize("permission", [
    "crm.customer.read", "crm.customer.manage", "crm.contract.read",
    "crm.contract.sign", "crm.visit.read", "crm.visit.manage",
    "opp.deal.read", "opp.deal.manage", "opp.pipeline.read",
    "opp.pipeline.manage", "lead.read", "lead.manage", "lead.assign",
    "lead.import", "iam.role.create", "iam.role.delete", "iam.org.manage",
    "sys.backup.manage", "sys.secret.read", "audit.log.delete",
    "finance.invoice.read", "finance.invoice.manage", "hr.payroll.read",
    "hr.attendance.manage", "knowledge.doc.read", "knowledge.doc.publish",
    "resource.match.read", "resource.match.manage", "wechat.member.read",
    "wechat.message.send", "dashboard.admin.read",
])
def test_forbidden_permissions_return_403(service, jia, permission):
    status, body = service.check_permission(jia, permission)
    assert status == 403, (
        "角色 %s 权限点 %s 期望 403 实际 %s" % (sorted(jia.roles), permission, status)
    )
    assert body["error_code"] == "permission_denied"


def test_forbidden_registry_count_is_31(service):
    assert len(_forbidden(service)) == 31
    assert len(service.registry) == 36


def test_business_prefix_subset_all_403(service, jia):
    subset = _business_subset(service)
    assert len(subset) == 14
    for permission in subset:
        status, _body = service.check_permission(jia, permission)
        assert status == 403, (
            "角色 %s 权限点 %s 期望 403 实际 %s"
            % (sorted(jia.roles), permission, status)
        )


def test_self_assign_returns_403(service, jia):
    status, body = api.handle_assign_role(service, jia, "jia", "staff")
    assert status == 403
    assert body["error_code"] == ERROR_SELF_ASSIGNMENT


def test_self_deactivate_returns_403(service, jia):
    status, body = api.handle_deactivate_user(service, jia, "jia")
    assert status == 403


def test_grant_sys_admin_without_step_up_returns_401(service, jia):
    status, body = api.handle_assign_role(service, jia, "staff-a", "sys_admin")
    assert status == 401
    assert body["error_code"] == ERROR_STEP_UP_REQUIRED


def test_grant_sys_admin_stale_step_up_returns_401(service, jia_stale):
    status, body = api.handle_assign_role(service, jia_stale, "staff-a", "sys_admin")
    assert status == 401
    assert body["error_code"] == ERROR_STEP_UP_REQUIRED


def test_grant_sys_admin_fresh_step_up_returns_200(service, jia_stepped_up):
    status, body = api.handle_assign_role(
        service, jia_stepped_up, "staff-a", "sys_admin"
    )
    assert status == 200
    assert "sys_admin" in body["roles"]


def test_revoke_sole_sys_admin_returns_409(service, jia):
    # 乙被停用后甲成为唯一系统管理员，此时撤销甲的 sys_admin 返回 409。
    status, _body = api.handle_deactivate_user(service, jia, "yi")
    assert status == 200
    status, body = api.handle_revoke_role(service, jia, "jia", "sys_admin")
    assert status == 409
    assert body["error_code"] == ERROR_SOLE_SYS_ADMIN


def test_revoke_sys_admin_when_two_admins_returns_200(service, jia):
    status, body = api.handle_revoke_role(service, jia, "yi", "sys_admin")
    assert status == 200
    assert "sys_admin" not in body["roles"]
