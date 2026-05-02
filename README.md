# 云安全告警分析轻量实验代码包

本代码包对应课程报告《基于大模型的云安全告警分析与辅助处置方法探讨》的“相关实验结果”部分。

## 实验定位

- 不接入真实云平台；
- 不使用真实企业日志；
- 数据为课程报告构造的 12 条典型云安全告警样本；
- 规则基线由 `rule_baseline.py` 真实运行生成；
- 大模型辅助结果为依据统一提示词进行案例分析后整理的结构化 JSON；
- 评价脚本真实运行，生成 CSV、JSON 和 PNG 图表。

## 文件说明

| 文件 | 作用 |
|---|---|
| `alerts.json` | 12 条模拟云安全告警样本 |
| `alerts.csv` | 由脚本导出的样本摘要表 |
| `rule_baseline.py` | 规则基线分析脚本 |
| `llm_analysis_prompt.txt` | 大模型分析提示词模板 |
| `llm_outputs.json` | 大模型辅助分析结构化结果 |
| `evaluate_results.py` | 评价脚本 |
| `run_experiment.py` | 一键运行入口 |
| `export_prompt_cases.py` | 导出每条告警的提示词案例 |
| `results.csv` | 逐条样本对比结果 |
| `summary.json` | 主要评价指标汇总 |
| `metrics_detail.json` | 指标长表 |
| `metric_comparison.png` | 指标对比图 |
| `risk_distribution.png` | 风险等级分布图 |
| `teacher_note.md` | 面向课程验收的说明材料 |

## 运行方式

```bash
pip install -r requirements.txt
python run_experiment.py
```

运行后会重新生成：`alerts.csv`、`results.csv`、`summary.json`、`metrics_detail.json`、`metric_comparison.png`、`risk_distribution.png`。

## 重要说明

本实验用于课程报告的方法可行性验证，不能代表真实生产环境性能。若老师追问“大模型输出是否由 API 实时生成”，应如实说明：本报告采用统一提示词进行交互式案例分析后，将结果固化为 `llm_outputs.json`，再由评价脚本统一计算指标；没有进行商业 API 批量调用，也没有接入真实云账号。
