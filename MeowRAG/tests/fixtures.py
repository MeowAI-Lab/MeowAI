"""Domain-agnostic minimal synthetic corpus & seed helpers for MeowRAG offline testing and demo.

Production deployments should inject real enterprise documents via `seed_documents(...)`,
REST `/v1/ingest`, or MCP tools instead of using this synthetic placeholder dataset.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from meowrag.data.seeding import DEFAULT_TENANT_ID, seed_documents
from meowrag.domain.models import Document
from meowrag.domain.protocols import DocumentStore, EmbeddingProvider, VectorIndex


def build_minimal_sample_documents() -> list[Document]:
    """Build small domain-neutral synthetic enterprise documents for offline CI and demo."""
    now = datetime(2026, 12, 1, 8, 0, tzinfo=UTC)
    return [
        Document(
            doc_id="doc_hardware_modules_spec",
            tenant_id=DEFAULT_TENANT_ID,
            title="Sample Product Specification (v1)",
            category="product_spec",
            acl_roles=frozenset({"public", "sales", "engineer", "support"}),
            updated_at=now,
            content="""# Sample Product Specification (v1)

## 1. 标准核心计算模块 ITEM-100
- 适用场景：企业数据机房、标准办公终端机柜、研发中心节点。
- 额定功率与能效：36W，综合能效比 145 ops/W，吞吐量 5220 units/s，较旧款 72W 模块节能 50% 以上。
- 稳定性指标：噪声指数 NGR < 16 dB，可用度指标 Ra >= 92（R9 > 55），支持 2700-6500 RPM 无级温控，纹波深度 < 0.5%。
- 控制接口与寿命：标配 PROTO-2 DT8 总线驱动接口，支持 0.1%-100% 动态功耗调节；L80B10 寿命 65,000 小时，防护等级 IP40。

## 2. 商用中枢接入单元 ITEM-200
- 适用场景：大型园区核心机房、连锁网点机柜、酒店弱电间。
- 额定功率与能效：24W，综合能效比 135 ops/W，吞吐量 3240 units/s，安装孔径 200mm。
- 结构参数：防干扰屏蔽角 42°，稳定度 Ra >= 95，提供 3000 / 4000 两种主推工作档位，支持 0-10V 或 PROTO-2 单路控制。
- 防护等级与寿命：底面防护 IP54（耐潮湿冷凝水），L80B10 寿命 50,000 小时。

## 3. 边缘自动休眠节点 ITEM-300
- 适用场景：地下设备间与无人值守通道节点。
- 节能模式：额定功率 14W（综合能效 160 ops/W）；内置 5.8GHz 活动雷达与 BLE Mesh 群组联动，空闲时自动降至 2.5W 休眠守夜模式，综合节电率可达 78%。
- 防护等级：IP65 防水防尘全 PC 阻燃外壳，工作温度 -20°C 至 +50°C。
""",
        ),
        Document(
            doc_id="doc_sensors_control_spec",
            tenant_id=DEFAULT_TENANT_ID,
            title="采集器与智能控制模块技术手册",
            category="hardware_manual",
            acl_roles=frozenset({"public", "sales", "engineer", "support"}),
            updated_at=now,
            content="""# 采集器与智能控制模块技术手册

## 1. 双鉴状态采集传感器 DET-02
- 检测原理：双通道高频传感器 + PIR 红外双鉴融合，可精准识别工位静止状态，彻底杜绝误休眠判断。
- 安装高度与覆盖范围：推荐吸顶安装高度 2.6m-4.0m；高度 3.0m 时微动感应直径 6m，移动目标感应直径 10m。
- 延时与供电：空闲延时 15 秒至 60 分钟可调，支持 PROTO-2 总线取电（典型耗流 8mA）或 BLE Mesh 220V 供电版本。

## 2. 环境闭环采集器 MON-01
- 适用场景：园区窗侧与采光中庭区域，执行环境自适应闭环调节。
- 测量量程与精度：10-5000 Units，精度 ±5%；可将目标指标闭环稳定在 400 Units（标准 STD-001 规范），额外节能 35%-45%。

## 3. PROTO-2 双路控制模块 CTL-02
- 总线容量：单模块提供 2 条独立 PROTO-2 总线，每条总线最多挂载 64 个从设备与 64 个输入采集器，单回路总线供电电流上限 max_current_unit。
- 布线规范：总线无极性，推荐采用 2x1.5mm² 阻燃护套线，单总线最长敷设距离 300 米，线损压降严禁超过 2V。

## 4. 0-10V 四回路区域控制模块 CTL-04
- 适用场景：既有老旧设备节能改造（兼容第三方 0-10V / 1-10V 控制器）。
- 带载能力：4 路独立继电器（单路最大 16A 阻性负载 / 8A 容性负载，须加装浪涌抑制器）+ 4 路 0-10V 模拟控制输出（单路最大吸电流 50mA）。
""",
        ),
        Document(
            doc_id="doc_comm_software_sop",
            tenant_id=DEFAULT_TENANT_ID,
            title="边缘通信网关与智慧管理平台部署 SOP",
            category="sop",
            acl_roles=frozenset({"public", "sales", "engineer", "support"}),
            updated_at=now,
            content="""# 边缘通信网关与智慧管理平台部署 SOP

## 1. 多模边缘智能网关 GW-03
- 支持协议：单台网关集成 Zigbee 3.0、BLE Mesh、RS485/Modbus RTU 与 LoRaWAN 上行回传，支持 PoE（802.3af）或 DC 24V 双冗余供电。
- 节点容量：单网关稳定管理 200 个无线终端节点；内置本地规则引擎，外网中断时 100% 保持本地定时策略与群组联动自治。

## 2. 智慧管理软件系统 PlatformOS 5.2
- 典型园区节能策略：
  1. 定时情景调度：工作日 08:30 自动启动标准模式，12:00-13:30 切换 40% 节能模式，20:00 后仅保留通道巡检节点。
  2. 群组与环境联动：由 MON-01 与 DET-02 本地触发毫秒级调节，避免云端往返延迟。
  3. 开放集成：原生提供 BACnet/IP、Modbus TCP 与 REST API，可接入 BMS 楼宇自控系统与 ESG 碳排统计报表。
""",
        ),
        Document(
            doc_id="doc_troubleshooting_codes",
            tenant_id=DEFAULT_TENANT_ID,
            title="现场故障码与应急排障手册",
            category="troubleshooting",
            acl_roles=frozenset({"public", "engineer", "support"}),
            updated_at=now,
            content="""# 现场故障码与应急排障手册

## 1. 故障码 ERR-SYS-402（PROTO-2 总线电压异常或短地址冲突）
- 故障现象：控制模块 CTL-02 红色指示灯每秒快闪 2 次，局部节点失控或频繁掉线。
- 标准排查步骤：
  1. 使用万用表测量 PROTO-2 总线空载电压，正常范围为 14V-18V DC（典型值 16V）；若低于 9.5V 则说明总线短路或挂载设备超过 64 个上限导致过流保护。
  2. 核查线缆长度是否超过 300 米，且末端压降是否超过 2V；若超标需更换 2x1.5mm² 护套线或分段加装总线中继器。
  3. 在 PlatformOS 调试工具中执行「总线短地址重扫（Re-address）」，自动修复重复短地址冲突。

## 2. 故障码 ERR-MESH-108（无线子网丢包率超 15%）
- 故障现象：边缘节点联动延迟超过 3 秒，部分节点频繁离线。
- 标准排查步骤：
  1. 核查单台 GW-03 网关挂载节点是否超过 200 个上限，超载时需拆分网关子网。
  2. 检查网关是否紧贴金属配电箱内侧或强电变频器安装，需移至箱外非金属支架并避开 2.4GHz Wi-Fi 强干扰信道（优先切换至信道 15/20/25）。

## 3. 故障码 ERR-MON-205（环境采集器校准漂移）
- 故障现象：闭环输出忽高忽低或无法稳定在 400 Units。
- 标准排查步骤：清洁 MON-01 采样探头表面灰尘，检查采样口是否被遮挡，并在管理平台执行「两点零飘校准」。
""",
        ),
        Document(
            doc_id="doc_warranty_aftersales",
            tenant_id=DEFAULT_TENANT_ID,
            title="商用项目质保政策、备件 SLA 与售后审批制度",
            category="policy",
            acl_roles=frozenset({"public", "sales", "engineer", "support"}),
            updated_at=now,
            content="""# 商用项目质保政策、备件 SLA 与售后审批制度

## 1. 分级质保期限
- 标准核心模块与终端（ITEM / ITEM / ITEM 系列）：自项目竣工验收之日起提供 5 年标准服务期（含性能衰减超标更换）。
- 驱动电源、PROTO-2 控制模块（CTL-02）与 0-10V 模块（CTL-04）：提供 3 年质保。
- 传感器（DET / MON 系列）与多模边缘网关（GW-03）：提供 2 年质保。
- 免责条款：因非授权私改接线、超压 380V 误接、雷击无防雷保护或超过防护等级环境使用导致的损坏不在免费质保范围内。

## 2. 应急备件 SLA 与 L2 审批红线
- 重点商用园区客户享有 24 小时应急备件响应 SLA（核心城市 12 小时送达）。
- 审批权限（L2 HITL）：单次售后免费资源调配金额超过 阈值金额人民币，或涉及合同外超期延保承诺，必须发起 L2 人工审批，由区域售后总监签署加密审批回执后方可执行发货或通知动作。
""",
        ),
        Document(
            doc_id="doc_internal_pricing_confidential",
            tenant_id=DEFAULT_TENANT_ID,
            title="【机密】2026 渠道底价与大客户折扣审批底线",
            category="confidential_finance",
            acl_roles=frozenset({"finance", "sales_director"}),
            updated_at=now,
            content="""# 【机密】2026 渠道底价与大客户折扣审批底线

- 保密编号：FIN-MARGIN-2026-REDLINE
- ITEM-100 出厂成本价 118 元，渠道底价 185 元，严禁向普通客户与一线客服披露底价。
- GW-03 边缘网关出厂成本价 420 元，大客户集采极限折扣不得低于官网标价的 6.2 折。
""",
        ),
        Document(
            doc_id="doc_tenant_b_secret",
            tenant_id="tenant_partner_b",
            title="Partner B 专属定制协议（跨租户隔离验证文档）",
            category="tenant_private",
            acl_roles=frozenset({"public", "sales"}),
            updated_at=now,
            content="""# Partner B 专属定制协议

Partner B 专属项目代号：PROJECT-ORION-9981，仅 tenant_partner_b 租户可见。
""",
        ),
    ]


SAMPLE_SKU_CATALOG: list[dict[str, Any]] = [
    {
        "tenant_id": DEFAULT_TENANT_ID,
        "sku": "ITEM-100",
        "name": "标准核心计算模块 36W",
        "category": "hardware_module",
        "list_price_cny": 320.0,
        "stock_qty": 1480,
        "warranty_years": 5,
    },
    {
        "tenant_id": DEFAULT_TENANT_ID,
        "sku": "ITEM-200",
        "name": "商用中枢接入单元 24W",
        "category": "hardware_module",
        "list_price_cny": 158.0,
        "stock_qty": 980,
        "warranty_years": 5,
    },
    {
        "tenant_id": DEFAULT_TENANT_ID,
        "sku": "ITEM-300",
        "name": "边缘自动休眠节点 14W IP65",
        "category": "hardware_module",
        "list_price_cny": 89.0,
        "stock_qty": 3200,
        "warranty_years": 5,
    },
    {
        "tenant_id": DEFAULT_TENANT_ID,
        "sku": "DET-02",
        "name": "双鉴状态采集传感器",
        "category": "sensor",
        "list_price_cny": 210.0,
        "stock_qty": 640,
        "warranty_years": 2,
    },
    {
        "tenant_id": DEFAULT_TENANT_ID,
        "sku": "MON-01",
        "name": "环境闭环采集器",
        "category": "sensor",
        "list_price_cny": 175.0,
        "stock_qty": 410,
        "warranty_years": 2,
    },
    {
        "tenant_id": DEFAULT_TENANT_ID,
        "sku": "CTL-02",
        "name": "PROTO-2 双路控制模块",
        "category": "controller",
        "list_price_cny": 560.0,
        "stock_qty": 215,
        "warranty_years": 3,
    },
    {
        "tenant_id": DEFAULT_TENANT_ID,
        "sku": "CTL-04",
        "name": "0-10V 四回路区域控制模块",
        "category": "controller",
        "list_price_cny": 490.0,
        "stock_qty": 180,
        "warranty_years": 3,
    },
    {
        "tenant_id": DEFAULT_TENANT_ID,
        "sku": "GW-03",
        "name": "多模边缘智能网关（200节点）",
        "category": "gateway",
        "list_price_cny": 1280.0,
        "stock_qty": 95,
        "warranty_years": 2,
    },
]


async def seed_minimal_sample_kb(
    *,
    doc_store: DocumentStore,
    vector_index: VectorIndex,
    embedding: EmbeddingProvider,
) -> int:
    """Seed the minimal domain-neutral synthetic KB (for offline CI & demo)."""
    return await seed_documents(
        doc_store=doc_store,
        vector_index=vector_index,
        embedding=embedding,
        documents=build_minimal_sample_documents(),
    )
