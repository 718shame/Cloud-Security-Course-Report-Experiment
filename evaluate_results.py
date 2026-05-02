"""评价脚本：生成课程报告实验部分所需表格和图表。

运行后会生成：
- results.csv：逐条样本对比结果；
- summary.json：主要指标汇总；
- metrics_detail.json：指标长表；
- metric_comparison.png：规则基线与大模型辅助指标对比图；
- risk_distribution.png：风险等级分布对比图。
"""
from __future__ import annotations

import csv
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Set

import matplotlib.pyplot as plt

from rule_baseline import analyze_alert

BASE = Path(__file__).resolve().parent
RISK_ORDER = {"低": 1, "中": 2, "高": 3, "严重": 4}


def load_json(name: str) -> Any:
    return json.loads((BASE / name).read_text(encoding="utf-8"))


def exact_acc(alerts: List[Dict[str, Any]], outputs: Dict[str, Dict[str, Any]], key: str, expected_key: str) -> float:
    return sum(1 for a in alerts if outputs[a["alert_id"]][key] == a[expected_key]) / len(alerts)


def near_risk_acc(alerts: List[Dict[str, Any]], outputs: Dict[str, Dict[str, Any]]) -> float:
    ok = 0
    for a in alerts:
        pred = outputs[a["alert_id"]]["predicted_risk"]
        exp = a["expected_risk"]
        if abs(RISK_ORDER[pred] - RISK_ORDER[exp]) <= 1:
            ok += 1
    return ok / len(alerts)


def _stage_tokens(stage: str) -> Set[str]:
    parts = re.split(r"\s*(?:\+|/|,|;)\s*", stage)
    return {p.strip().lower() for p in parts if p.strip()}


def stage_overlap_acc(alerts: List[Dict[str, Any]], outputs: Dict[str, Dict[str, Any]]) -> float:
    ok = 0
    for a in alerts:
        exp = _stage_tokens(a["expected_stage"])
        pred = _stage_tokens(outputs[a["alert_id"]].get("attack_stage", ""))
        if exp & pred:
            ok += 1
    return ok / len(alerts)


def avg_score(alerts: List[Dict[str, Any]], outputs: Dict[str, Dict[str, Any]], key: str) -> float:
    return sum(float(outputs[a["alert_id"]].get(key, 0)) for a in alerts) / len(alerts)


def setup_chinese_font() -> None:
    try:
        import matplotlib.font_manager as fm
        candidates = [
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc",
            "/usr/share/fonts/truetype/arphic/ukai.ttc",
            "C:/Windows/Fonts/msyh.ttc",
            "C:/Windows/Fonts/simhei.ttf",
        ]
        for c in candidates:
            if Path(c).exists():
                fm.fontManager.addfont(c)
                plt.rcParams["font.sans-serif"] = [fm.FontProperties(fname=c).get_name()]
                break
        plt.rcParams["axes.unicode_minus"] = False
    except Exception:
        pass


def write_results_csv(alerts: List[Dict[str, Any]], rule: Dict[str, Dict[str, Any]], llm: Dict[str, Dict[str, Any]]) -> None:
    with (BASE / "results.csv").open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow([
            "alert_id", "expected_type", "rule_type", "llm_type",
            "expected_risk", "rule_risk", "llm_risk",
            "expected_stage", "rule_stage", "llm_stage",
        ])
        for a in alerts:
            aid = a["alert_id"]
            writer.writerow([
                aid,
                a["expected_type"], rule[aid]["predicted_type"], llm[aid]["predicted_type"],
                a["expected_risk"], rule[aid]["predicted_risk"], llm[aid]["predicted_risk"],
                a["expected_stage"], rule[aid].get("attack_stage", ""), llm[aid].get("attack_stage", ""),
            ])


def write_alerts_csv(alerts: List[Dict[str, Any]]) -> None:
    with (BASE / "alerts.csv").open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["alert_id", "source", "asset_importance", "title", "expected_type", "expected_risk", "expected_stage"])
        for a in alerts:
            writer.writerow([a["alert_id"], a["source"], a["asset_importance"], a["title"], a["expected_type"], a["expected_risk"], a["expected_stage"]])


def plot_metric_comparison(metrics: List[Dict[str, Any]]) -> None:
    names = ["类型识别准确率", "风险等级完全一致率", "风险等级相邻容忍率", "攻击阶段重叠率", "解释完整性均分", "处置建议完整性均分", "攻击链关联均分"]
    rule_vals = [next(m["value"] for m in metrics if m["method"] == "规则基线" and m["metric"] == name) for name in names]
    llm_vals = [next(m["value"] for m in metrics if m["method"] == "大模型辅助" and m["metric"] == name) for name in names]
    y = list(range(len(names)))
    h = 0.36
    plt.figure(figsize=(9, 5.6))
    plt.barh([i + h / 2 for i in y], rule_vals, h, label="规则基线")
    plt.barh([i - h / 2 for i in y], llm_vals, h, label="大模型辅助")
    plt.yticks(y, names)
    plt.xlim(0, 1.05)
    plt.xlabel("归一化得分")
    plt.title("规则基线与大模型辅助分析结果对比")
    plt.legend(loc="lower right")
    plt.tight_layout()
    plt.savefig(BASE / "metric_comparison.png", dpi=220)
    plt.close()


def plot_risk_distribution(alerts: List[Dict[str, Any]], rule: Dict[str, Dict[str, Any]], llm: Dict[str, Dict[str, Any]]) -> None:
    risk_levels = ["低", "中", "高", "严重"]
    expected = Counter(a["expected_risk"] for a in alerts)
    rule_c = Counter(rule[a["alert_id"]]["predicted_risk"] for a in alerts)
    llm_c = Counter(llm[a["alert_id"]]["predicted_risk"] for a in alerts)
    x = list(range(len(risk_levels)))
    w = 0.25
    plt.figure(figsize=(8, 4.8))
    plt.bar([i - w for i in x], [expected[r] for r in risk_levels], w, label="预期标注")
    plt.bar(x, [rule_c[r] for r in risk_levels], w, label="规则基线")
    plt.bar([i + w for i in x], [llm_c[r] for r in risk_levels], w, label="大模型辅助")
    plt.xticks(x, risk_levels)
    plt.ylabel("样本数量")
    plt.title("风险等级分布对比")
    plt.legend()
    plt.tight_layout()
    plt.savefig(BASE / "risk_distribution.png", dpi=220)
    plt.close()


def main() -> None:
    setup_chinese_font()
    alerts = load_json("alerts.json")
    llm_outputs = {x["alert_id"]: x for x in load_json("llm_outputs.json")}
    rule_outputs = {a["alert_id"]: analyze_alert(a) for a in alerts}

    metrics = [
        {"method": "规则基线", "metric": "类型识别准确率", "value": exact_acc(alerts, rule_outputs, "predicted_type", "expected_type")},
        {"method": "大模型辅助", "metric": "类型识别准确率", "value": exact_acc(alerts, llm_outputs, "predicted_type", "expected_type")},
        {"method": "规则基线", "metric": "风险等级完全一致率", "value": exact_acc(alerts, rule_outputs, "predicted_risk", "expected_risk")},
        {"method": "大模型辅助", "metric": "风险等级完全一致率", "value": exact_acc(alerts, llm_outputs, "predicted_risk", "expected_risk")},
        {"method": "规则基线", "metric": "风险等级相邻容忍率", "value": near_risk_acc(alerts, rule_outputs)},
        {"method": "大模型辅助", "metric": "风险等级相邻容忍率", "value": near_risk_acc(alerts, llm_outputs)},
        {"method": "规则基线", "metric": "攻击阶段重叠率", "value": stage_overlap_acc(alerts, rule_outputs)},
        {"method": "大模型辅助", "metric": "攻击阶段重叠率", "value": stage_overlap_acc(alerts, llm_outputs)},
        {"method": "规则基线", "metric": "解释完整性均分", "value": avg_score(alerts, rule_outputs, "explanation_score") / 5},
        {"method": "大模型辅助", "metric": "解释完整性均分", "value": avg_score(alerts, llm_outputs, "explanation_score") / 5},
        {"method": "规则基线", "metric": "处置建议完整性均分", "value": avg_score(alerts, rule_outputs, "action_score") / 5},
        {"method": "大模型辅助", "metric": "处置建议完整性均分", "value": avg_score(alerts, llm_outputs, "action_score") / 5},
        {"method": "规则基线", "metric": "攻击链关联均分", "value": avg_score(alerts, rule_outputs, "chain_score") / 5},
        {"method": "大模型辅助", "metric": "攻击链关联均分", "value": avg_score(alerts, llm_outputs, "chain_score") / 5},
    ]

    write_alerts_csv(alerts)
    write_results_csv(alerts, rule_outputs, llm_outputs)
    summary = {m["method"] + ":" + m["metric"]: round(m["value"], 4) for m in metrics}
    (BASE / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    (BASE / "metrics_detail.json").write_text(json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8")
    plot_metric_comparison(metrics)
    plot_risk_distribution(alerts, rule_outputs, llm_outputs)
    print("实验运行完成，已生成：alerts.csv、results.csv、summary.json、metrics_detail.json、metric_comparison.png、risk_distribution.png")


if __name__ == "__main__":
    main()
