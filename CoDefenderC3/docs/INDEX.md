# 说明文档索引

核对日期：**2026-11-11**（2026-12-06 清理 11 处失效链接）。以当前工作区代码、配置、启动脚本和 CLI 参数为准。本次覆盖仓库已跟踪的 24 份 Markdown 说明，另新增本索引；不修改论文 PDF、第三方依赖文档、日志或 JSON 测试证据。

## 1. 当前操作指南

| 文档 | 用途 |
|---|---|
| [仓库 README](../../README.md) | Web 全栈开发/生产启动、检测队列及后端接口 |
| [CoDefenderC3 README](../README.md) | 模型组件入口与目录导航 |
| [模型服务 README](README.md) | 共享监听、依赖、生产/开发启动、响应协议及管理接口 |
| [模型服务 API 接口文档](API_REFERENCE.md) | 可独立转发：路由、请求/响应、状态码、签名更新及入口差异 |
| [TESTING](TESTING.md) | 单元回归、真实 PE 验证、HTTP 检查及验收边界 |
| [p10 使用说明](USAGE_P10.md) | 32 模型 + top-3 融合：启动、验证、阈值、换权重 |
| [p10 Docker 构建](DOCKER_P10.md) | CPU / GPU 镜像、导出、故障排查 |
| [p10 权重版本对照](P10_WEIGHTS.md) | 原始 bundle / runtime bundle 的 revision 与 tag / main |
| [Docker 测试脚本](DOCKER_TEST_SCRIPTS_USAGE.md) | 构建前检查、冒烟测试范围及脚本已知限制 |
| [SMDA 后端](SMDA_BACKEND.md) | 默认后端、CPU/GPU 镜像、超时和缓存 |
| [开发响应字段](DEV_RESPONSE_FIELDS.md) | 开发投影裁剪项与诊断字段语义 |
| [模型与参考材料](PAPERS.md) | 当前 33 模型 / 15 视图、候选状态和代码/PDF 入口 |
| [论文目录入口](../papers/PAPERS.md) | 指向唯一维护的模型参考页，避免重复漂移 |
| [训练指南](../train/README.md) | 已实现的数据构建、训练、续跑和产物验证 |
| [签名库预检与更新](README.md#生产签名日更) | 生产/兼容入口共用卷、预检顺序、ZIP 格式与写库风险；卷初始化见同文档 3.4 |
| [签名布局只读检查](../docker/check_signature_layout.py) | 只读检查签名目录与分片；不验证 SQLite schema/签名质量，完整操作见上一条 |

## 2. 训练现状与规划

| 文档 | 定位 |
|---|---|
| [2026 重训计划](../train/RETRAIN_2026_PLAN.md) | 当前工具链、验收门槛和后续工作；不是“已完成全部重训”的报告 |

`train_incremental.py`、`ingest_new_samples.py`、`train_malgraph.py` 等规划中的命令目前不存在。`--resume` 复用已完成模型产物，不代表恢复某个 epoch 的优化器/RNG 状态。训练结果验证、质量评估和在线发布是不同阶段。

## 3. 历史记录（保留证据，不作为当前操作说明）

原列出的 8 份历史记录正文已按历史清理口径移除，索引不再保留入口；`docs/test-records/` 中的原始证据不改动。旧命令、路径、链接和统计如有留存仅按历史快照看待，不能直接套用当前环境，也不将历史数据改写成新结果。

## 4. 维护与核对规则

- **启动看入口代码**：[engine/serve.py](../engine/serve.py) + [startup.py](../engine/startup.py)。共享启动默认 SMDA；Web/生产/开发三种协议共享一个模型进程。开发入口需单独启用，环境档位不能代替协议选择。
- **返回看投影和策略**：[生产投影](../engine/projection.py)、[开发投影](../engine/dev/projection.py)、[预测策略](../engine/prediction_policy.py)。现有 Web 必须连接 Web 兼容入口，不能直接换为生产精简接口。
- **接口看路由**：[模型 API](../engine/app.py)、[Web 后端](../../web/FastAPI/main.py)。区分上传、任务轮询与最终报告；HTTP 成功不等于模型/数据库全部成功。
- **模型看部署而非目录数量**：[config.py](../config.py)、[model_registry.py](../model_registry.py)、[装载代码](../models/ensemble.py)及 `/model-info`。配置中的 V11 候选不计入当前默认部署。
- **训练看现有 CLI**：[build_minimal_dataset.py](../train/build_minimal_dataset.py)、[train_all.py](../train/train_all.py)、[verify_trained_ensemble.py](../train/verify_trained_ensemble.py)。结构验证不能代替模型质量或生产验收。
- 本次为代码/文档一致性核对及文档静态检查，不是重新执行全接口、全量训练、Docker 生产部署或真实后端差分的验收报告。运行验证流程见 [TESTING](TESTING.md)。
