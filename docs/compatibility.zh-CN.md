# 应用与数据库兼容性

[English](compatibility.md) · [简体中文](compatibility.zh-CN.md) · [文档导航](README.zh-CN.md)

**4.0.x 应用版本**与 **PostgreSQL Access 数据库结构版本**相互独立。更换二进制或容器镜像会保留已有数据库结构。启动时宿主检查结构和租户模式，不会自动迁移。

## 选择新装方式

| 目标 | Access 结构 | 准备方式 |
| --- | --- | --- |
| 体验标准管理后台 | `tenant_v6` | [Docker 快速启动](docker-quickstart.zh-CN.md)或按 `dev_env.sh` 的默认配置初始化 |
| 使用 ML-DSA-44 设备证明，暂不启用 V4 治理 | `tenant_v7` | 先[指定设备证明算法](post-quantum-signatures.md)，再对全新 Schema 运行 `db-init` |
| 启用个人账号和租户治理 | `tenant_v8` | 选择 `enabled` 模式，在全新 Schema 上运行 `embedded-idp-app v4-schema init --config host.json`，初始化管理员并配置所需功能。[完整 V4 体验](v4-local-experience.zh-CN.md)会在临时数据库中自动完成这些步骤。 |

JWT 默认使用 RS256，设备证明默认使用 Ed25519。仅将 JWT 切换到 ML-DSA-44 可沿用 `tenant_v6`。设备证明使用 ML-DSA-44 需要 `tenant_v7` 或 `tenant_v8` 并显式配置。数据库结构满足条件不会自动开放可选接口或切换算法。

## 核对已有环境

先在 **IdP 实际使用的 Schema** 中查询已记录的租户模式和结构版本，将下方的 `your_schema` 替换为实际名称。

```sql
SELECT tenancy_mode, module_version FROM your_schema.access_state;
```

- **`tenant_v6`** 可继续用于默认配置。目前没有从 v6 原地升级到 v7 或 v8 的受支持路径。体验 V4 请另用独立数据库，保留原有数据。
- **`tenant_v7`** 可直接升级至 v8。先在副本上预演并验证备份可恢复。正式升级时停止所有写入者，完成备份并验证，针对同一宿主配置依次执行[预检、升级和检查（英文）](standalone-app-v1.md#v4-database-preparation)，通过后再恢复写入。
- **`tenant_v8`** 可以运行 `embedded-idp-app v4-schema check --config host.json` 核对 Access 结构。还要另外验证已配置的功能和宿主就绪状态。
- **更早版本**请查阅[分版本升级步骤](device-scan-login-upgrade.zh-CN.md#选择升级路径)。升级到 v6 后仍无法直接迁移到 v8。

如果版本记录缺失、租户模式不符或布局未知，先排查目标数据库与配置。不要手工改写版本标记或运行初始化命令修复已有数据。
