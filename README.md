# clawhunt-3025-sys-admin-regression

ClawHunt #3025（S2-IAM-030）最小可验证样品：会员空间平台系统管理员
（sys_admin，org 级）权限回归测试。

本单为内置角色 sys_admin 编写权限回归测试（pytest），使用
require_permission 依赖、探针路由、权限点注册表、role_matrix.yml 种子
与真实的员工管理和角色分配接口；相关代码未合并时按本单矩阵用 fixture 构造。

只用虚构测试数据，不含任何真实个人信息或企业信息，不出现客户名称。

## 运行与测试

```bash
bash setup.sh
```

一键自测分三步：1/3 pytest；2/3 变异自证；3/3 MANIFEST 核验。
全部通过打印 `SELFTEST: PASS`。首次运行会自动建仓内 `.venv` 并安装
pytest 与 pyyaml。

也可直接跑：

```bash
python3 -m pytest -q tests/                 # 47 个测试
python3 scripts/mutation_check.py           # 变异自证（3 个变异均须被测试抓住）
```

## 验收结果（本机实测，见 evidence/ 原始日志）

- pytest：47 passed（见 `evidence/pytest-20261127.log`）。
- 变异自证：MUTATION CHECK: PASS，3/3 变异均被对应测试抓住
  （见 `evidence/mutation-check-20261127.log`）。
- 一键复跑：SELFTEST: PASS（见 `evidence/selftest-setup-sh-20261127.log`）。

验收标准对照：

1. 5 个允许项、2 个真实接口与 31 个自动生成的禁止项全部通过——
   5 个允许项参数化测试、GET /api/iam/users 返回两个会所的 4 名员工、
   POST /api/iam/users 邀请返回 201、31 个禁止项参数化测试全部通过；
   注册表共 36 个权限点，禁止项确为 31 个。
2. crm.、opp.、lead. 开头的 14 个权限点全部返回 403（测试断言）——
   `test_business_prefix_subset_all_403` 先断言子集确为 14 个，再逐个断言 403。
3. 给自己授角色返回 403 且错误代码为 self_assignment_forbidden（测试断言）——
   `test_self_assign_returns_403` 通过；甲停用自己返回 403 亦有测试覆盖。
4. 未做近 5 分钟二次验证时授予 sys_admin 返回 401，撤销唯一系统管理员返回 409——
   无二次验证与 6 分钟前验证均返回 401（step_up_required），1 分钟前验证返回 200；
   乙被停用后甲成为唯一系统管理员，此时撤销甲的 sys_admin 返回 409；
   两名管理员时撤销返回 200。

失败信息打印角色、权限点、期望与实际状态码（见 `src/iam.py` 的 403/401/409 返回体）。

## 文件说明

- `src/iam.py`：权限回归服务本体（权限探针、员工管理、角色分配、防越权规则）。
- `src/api.py`：接口适配层，返回 `(http_status, body)`，与约定接口的映射一致。
- `src/role_matrix.yml`：角色矩阵种子与权限点注册表（36 个权限点）。
- `src/stubs.py`：TOTP 二次验证桩、审计日志桩与真实对接点说明。
- `tests/test_role_sys_admin.py`：47 个 pytest 测试。
- `scripts/mutation_check.py`：变异自证脚本（3 个变异）。
- `MANIFEST`：仓内文件 SHA256 清单（不含 MANIFEST 自身与自测输出日志
  `evidence/selftest-setup-sh-20261127.log`，后者是自测的输出文件，
  写入即改变自身哈希，无法列入清单自证）。

## 对接点（接入真实系统时替换桩）

- require_permission 依赖：FastAPI 依赖项，读 `role_matrix.yml`；
  真实实现应从权限点注册表读 36 个权限点。
- TOTP 二次验证：令牌 amr 含 otp 且 step_up_at 在 5 分钟内才放行
  sys_admin 授予；真实实现应校验 TOTP 会话的签发时间。
- 员工管理接口：GET /api/iam/users 与 POST /api/iam/users；
  真实实现应返回两个会所的员工、邀请返回 201。
- 角色分配接口：POST /api/iam/roles/assign 与 revoke；
  真实实现须保留 self_assignment_forbidden（403）、
  step_up_required（401）、sole_sys_admin_required（409）三个错误码。
- 审计日志：每次角色授予/撤销/停用写一条含操作人、前后状态的记录；
  本样品未内置审计写盘，接入 S2-AUDIT 时补。

## 测试数据

虚构集团 1 个、会所 A 与 B；系统管理员「系统管理测试员甲」
「系统管理测试员乙」各 1 名（均已开启 TOTP），另有普通员工 2 名。
