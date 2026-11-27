# Laya-Sensitive v1.8 模型评测指标说明

`Laya-Sensitive v1.8` 是面向本地私有化部署的敏感信息检测与局部掩码引擎，支持对 **凭据/密钥（`credentials`）**、**身份证件（`identity_documents`）**、**私人财务（`private_financial`）**、**私人健康（`private_health`）** 四类敏感内容进行毫秒级识别，并在检测到真实敏感信息时自动定位起止区间、输出局部 `[REDACTED]` 掩码结果（尽量保留 JSON / XML / `.env` 等原有格式结构）。

---

## 一、敏感内容检测准确率（离线留出集）

| 评估维度 | 指标结果 |
|---|---:|
| **综合检测 F1（Holdout 测试集）** | **96.58%** |
| **误报率（FPR，Holdout 测试集）** | **1.55%** |
| **凭据 / 密钥类召回率（Recall）** | **99.44% – 100%** |
| **困难对照集（真实密钥 vs 同形哈希/UUID/环境变量）** | **误报率 0%** |
| **真实业务残余误报下降幅度（较上代版本）** | **-68.6%** |

---

## 二、敏感位置识别与局部掩码效果

| 评估维度 | 指标结果 | 说明 |
|---|---:|---|
| **密钥有效掩码率** | **94.77%** | 遮蔽核心字符使密钥彻底失效 |
| **密钥完整掩码率** | **89.5% – 91.9%** | 纯密钥值 100% 字符覆盖 |
| **身份证件定位 F1** | **82.78%** | Precision `84.3%` / Recall `81.3%` |
| **私人财务定位 F1** | **78.04%** | Precision `82.2%` / Recall `74.3%` |
| **常见 CLI 凭据掩码率** | **100%** | 覆盖 `curl`/`mysql`/`redis`/`docker`/`git` 等常见形态 |
| **良性文本误掩率** | **0.78%** | 几乎不误伤普通 SHA 哈希、UUID 与占位符 |

> 当检测到敏感内容但无法精确定位局部区间时，系统会自动触发安全兜底，回退为整段拦截替换（`[内容敏感，已被本地过滤]`），确保不放行敏感原文。

---

## 三、本地 CPU 推理耗时（FP32，6 核 CPU）

| 输入长度 | 平均响应耗时 |
|---|---:|
| 短文本（`< 256` tokens） | **`~72 ms`** |
| 中等文本（`256 – 511` tokens） | **`~291 ms`** |
| 长文本（`512 – 1024` tokens） | **`~450 – 650 ms`** |
| 重复文本（缓存命中） | **`< 10 ms`** |

---

## 四、API 返回示例

接口兼容 OpenAI Chat Completions 格式（`POST /v1/chat/completions`），返回结果包含判定动作、类别置信度、敏感字符区间 `spans` 与局部掩码后的 `safe_content`：

```json
{
  "action": "block",
  "categories": ["credentials"],
  "safe_content": "{\"sha256\": \"dd55df...\", \"auth\": {\"bearer_token\": \"[REDACTED]\"}}",
  "coverage_complete": true,
  "scores": {
    "credentials": 0.9942,
    "identity_documents": 0.0011,
    "private_financial": 0.0008,
    "private_health": 0.0003
  },
  "spans": [
    {"category": "credentials", "start": 127, "end": 165}
  ],
  "span_status": "complete"
}
```
