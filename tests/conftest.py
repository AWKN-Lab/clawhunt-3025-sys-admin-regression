"""pytest 配置与 fixture（ClawHunt #3025 样品，任务编码 S2-IAM-030）。

把样品根目录加入 sys.path，使 tests 能 import src。
每个测试用全新的 IamService：虚构集团 1 个、会所 A 与 B；
系统管理员「系统管理测试员甲」「系统管理测试员乙」各 1 名（均已开启 TOTP），
另有普通员工 2 名。只用虚构测试数据。
"""

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.iam import Actor, IamService  # noqa: E402


@pytest.fixture()
def service() -> IamService:
    return IamService()


@pytest.fixture()
def jia(service: IamService) -> Actor:
    """甲：sys_admin，TOTP 已开启，但未做近 5 分钟二次验证。"""
    return service.sys_admin_actor("jia")


@pytest.fixture()
def jia_stepped_up(service: IamService) -> Actor:
    """甲：sys_admin，1 分钟前刚做过二次验证。"""
    now = datetime.now(timezone.utc)
    return service.sys_admin_actor("jia", step_up_at=now - timedelta(minutes=1))


@pytest.fixture()
def jia_stale(service: IamService) -> Actor:
    """甲：sys_admin，二次验证已超过 5 分钟（6 分钟前）。"""
    now = datetime.now(timezone.utc)
    return service.sys_admin_actor("jia", step_up_at=now - timedelta(minutes=6))
