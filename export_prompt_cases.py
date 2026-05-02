"""将 alerts.json 中的样本导出为可复制到大模型对话框的提示词案例。"""
import json
from pathlib import Path

BASE = Path(__file__).resolve().parent
alerts = json.loads((BASE / "alerts.json").read_text(encoding="utf-8"))
template = (BASE / "llm_analysis_prompt.txt").read_text(encoding="utf-8")
out_dir = BASE / "prompt_cases"
out_dir.mkdir(exist_ok=True)
for alert in alerts:
    text = template + "\n\n【待分析告警】\n" + json.dumps(alert, ensure_ascii=False, indent=2)
    (out_dir / f"{alert['alert_id']}_prompt.txt").write_text(text, encoding="utf-8")
print(f"已导出 {len(alerts)} 个提示词案例到 prompt_cases/")
