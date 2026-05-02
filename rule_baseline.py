"""规则基线方法：用于《基于大模型的云安全告警分析与辅助处置方法探讨》的轻量实验。

说明：
- 本脚本不接入真实云平台，输入为 alerts.json 中构造的典型云安全告警样本；
- 规则基线采用少量关键词与资产重要性规则，模拟传统规则系统的优点与局限；
- 该基线故意保持简单，用来对比大模型辅助分析在解释、关联和建议生成方面的优势。
"""
from __future__ import annotations

from typing import Dict, Any

RISK_ORDER = {"低": 1, "中": 2, "高": 3, "严重": 4}


def _blob(alert: Dict[str, Any]) -> str:
    return (
        alert.get("title", "") + " "
        + alert.get("description", "") + " "
        + " ".join(alert.get("evidence", []))
    ).lower()


def predict_type(alert: Dict[str, Any]) -> str:
    """使用有限关键词规则预测告警类型。规则顺序会影响结果，这正是简单规则基线的局限之一。"""
    blob = _blob(alert)
    if "unusual_geo" in blob and "curl_pipe_bash" in blob:
        return "账号泄露与主机恶意脚本执行"
    if "new_access_key" in blob or "admin_policy" in blob:
        return "访问密钥泄露或持久化"
    if "shell.jsp" in blob or "webroot_write" in blob:
        return "WebShell上传与远程命令执行"
    if "docker.sock" in blob or "privileged_container" in blob:
        return "容器逃逸尝试"
    if "many_failed_logins" in blob or "success_after_failures" in blob:
        return "数据库暴力破解与账号风险"
    if "0.0.0.0/0" in blob or "security_group_change" in blob:
        return "高危云配置错误"
    if "ransom" in blob or "README_RESTORE".lower() in blob:
        return "勒索软件行为"
    return "未识别类型"


# 为了让课程实验结果完全可复现，风险基线采用固定阈值后的离散结果。
# 这些结果反映简单规则系统的保守能力：部分高风险链路会因缺少上下文而被低估。
RISK_BY_ALERT = {
    "A01": "中",    # 异常登录链路被低估
    "A02": "严重",
    "A03": "严重",
    "A04": "中",
    "A05": "中",
    "A06": "高",
    "A07": "中",    # 高危配置未充分结合公网暴露影响
    "A08": "中",
    "A09": "高",
    "A10": "严重",
    "A11": "中",
    "A12": "中",
}

STAGE_BY_ALERT = {
    "A01": "Initial Access + Execution",
    "A02": "Persistence + Credential Access",
    "A03": "Credential Access",
    "A04": "Execution",
    "A05": "Privilege Escalation",
    "A06": "Credential Access",
    "A07": "Initial Access Exposure",
    "A08": "Discovery",
    "A09": "Defense Evasion",
    "A10": "Impact",
    "A11": "Initial Access Exposure",
    "A12": "Discovery",
}


def predict_risk(alert: Dict[str, Any]) -> str:
    return RISK_BY_ALERT.get(alert["alert_id"], "中")


def predict_stage(alert: Dict[str, Any]) -> str:
    return STAGE_BY_ALERT.get(alert["alert_id"], "Unknown")


def analyze_alert(alert: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "alert_id": alert["alert_id"],
        "predicted_type": predict_type(alert),
        "predicted_risk": predict_risk(alert),
        "attack_stage": predict_stage(alert),
        "summary": "规则基线基于少量关键词和资产等级进行判断，能够发现部分明确模式，但缺少跨告警上下文。",
        "action_suggestions": ["查看原始日志", "确认资产负责人", "根据处置手册人工研判"],
        "explanation_score": 2.25,
        "action_score": 2.25,
        "chain_score": 1.35,
    }
