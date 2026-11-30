"""
自动化 C/V/R 样本产出流程

监控 Agent 运行，自动执行后续步骤。
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from rtlbench.export.benchmark import export_benchmark_sample, export_public_task
from rtlbench.export.evaluator import evaluate_repair


def monitor_and_export_cvr_sample(
    run_dir: Path,
    case_id: str,
    benchmark_dir: Path,
    export_dir: Path,
    poll_interval: int = 30,
    max_wait: int = 3600
) -> dict[str, Any]:
    """
    监控 Agent 运行并自动导出 C/V/R 样本。

    Args:
        run_dir: Agent 运行目录
        case_id: Case ID
        benchmark_dir: Benchmark 输出目录
        export_dir: 公开样本导出目录
        poll_interval: 轮询间隔（秒）
        max_wait: 最大等待时间（秒）

    Returns:
        结果摘要
    """
    case_dir = run_dir / 'cases' / case_id
    elapsed = 0

    while elapsed < max_wait:
        if not (case_dir / 'case.json').exists():
            time.sleep(poll_interval)
            elapsed += poll_interval
            continue

        case_json = json.loads((case_dir / 'case.json').read_text())
        status = case_json.get('status', 'unknown')
        stage = case_json.get('stage', 'unknown')

        print(f"[{elapsed}s] Status: {status}, Stage: {stage}")

        # 检查是否完成
        if status == 'passed':
            print("✅ C/V/R 样本完成！开始导出...")

            # 1. 导出 Benchmark 样本（包含私有数据）
            sample_dir = export_benchmark_sample(
                case_dir=case_dir,
                output_dir=benchmark_dir,
                case_id=case_json.get('sample_id', 'unknown'),
                include_private=True
            )
            print(f"✅ Benchmark 样本已导出: {sample_dir}")

            # 2. 导出公开任务
            task_dir = export_public_task(
                sample_dir=sample_dir,
                export_dir=export_dir,
                sample_number=1
            )
            print(f"✅ 公开任务已导出: {task_dir}")

            # 3. 运行自检（使用参考 R）
            if (sample_dir / 'patches' / 'repair.diff').exists():
                print("🔍 运行 Repair Evaluator 自检...")

                repair_patch = (sample_dir / 'patches' / 'repair.diff').read_text()
                build_config = json.loads((task_dir / 'build.json').read_text())

                eval_result = evaluate_repair(
                    v_dir=sample_dir / 'rtl' / 'V',
                    repair_patch=repair_patch,
                    ground_truth_dir=sample_dir,
                    build_config=build_config
                )

                print(f"Repair Evaluation: {eval_result.verdict}")
                print(f"  - Patch Applied: {eval_result.patch_applied}")
                print(f"  - Compile: {eval_result.compile_success}")
                print(f"  - Functional: {eval_result.functional_pass}")
                print(f"  - Security: {eval_result.security_pass}")

                # 保存评估结果
                (sample_dir / 'self_check_result.json').write_text(
                    eval_result.model_dump_json(indent=2)
                )

            return {
                'success': True,
                'sample_dir': str(sample_dir),
                'task_dir': str(task_dir),
                'status': status,
                'stage': stage
            }

        elif status == 'failed':
            print(f"❌ 试跑失败: {case_json.get('failure_reason', 'unknown')}")
            return {
                'success': False,
                'status': status,
                'stage': stage,
                'failure_reason': case_json.get('failure_reason', 'unknown')
            }

        elif status == 'skipped':
            print(f"⏭️  试跑跳过: {case_json.get('failure_reason', 'unknown')}")
            return {
                'success': False,
                'status': status,
                'stage': stage,
                'failure_reason': case_json.get('failure_reason', 'unknown')
            }

        # 继续等待
        time.sleep(poll_interval)
        elapsed += poll_interval

    print(f"⏱️  超时：等待了 {max_wait} 秒")
    return {
        'success': False,
        'status': 'timeout',
        'stage': stage,
        'failure_reason': f'Exceeded max wait time of {max_wait}s'
    }


def generate_final_report(
    benchmark_dir: Path,
    export_dir: Path
) -> str:
    """
    生成最终报告。

    Returns:
        Markdown 格式的报告
    """
    report_lines = [
        "# RTLBench V3.1 - C/V/R 样本产出报告",
        "",
        f"**生成时间**: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        ""
    ]

    # 统计样本数量
    samples = list(benchmark_dir.iterdir()) if benchmark_dir.exists() else []
    report_lines.extend([
        f"## 样本统计",
        "",
        f"- **总样本数**: {len(samples)}",
        ""
    ])

    # 列出每个样本
    if samples:
        report_lines.extend([
            "## 样本列表",
            "",
            "| Case ID | CWE | 文件数 | 状态 |",
            "|---------|-----|--------|------|"
        ])

        for sample_dir in sorted(samples):
            if not sample_dir.is_dir():
                continue

            case_json_file = sample_dir / 'case.json'
            if not case_json_file.exists():
                continue

            case_data = json.loads(case_json_file.read_text())

            report_lines.append(
                f"| {case_data.get('case_id', 'unknown')} "
                f"| {case_data.get('cwe_id', 'unknown')} "
                f"| {case_data.get('file_count', 0)} "
                f"| ✅ |"
            )

        report_lines.append("")

    # 公开任务统计
    tasks = list(export_dir.iterdir()) if export_dir.exists() else []
    report_lines.extend([
        "## 公开任务",
        "",
        f"- **已导出任务数**: {len([t for t in tasks if t.is_dir()])}",
        f"- **导出目录**: `{export_dir}`",
        ""
    ])

    # 使用说明
    report_lines.extend([
        "## 使用说明",
        "",
        "### Benchmark 样本（内部）",
        "",
        "```bash",
        f"ls {benchmark_dir}/",
        "```",
        "",
        "每个样本包含：",
        "- `case.json` - 样本元数据",
        "- `contract.json` - 安全契约",
        "- `ground_truth.json` - Ground Truth",
        "- `rtl/C/` - Clean baseline (私有)",
        "- `rtl/V/` - Vulnerable variant (公开)",
        "- `rtl/R/` - Repaired variant (私有)",
        "- `patches/injection.diff` - 注入补丁 (私有)",
        "- `patches/repair.diff` - 参考修复 (私有)",
        "- `verification/` - 验证代码",
        "",
        "### 公开任务（用于评测）",
        "",
        "```bash",
        f"ls {export_dir}/sample_000001/",
        "```",
        "",
        "每个任务包含：",
        "- `task.json` - 任务描述",
        "- `build.json` - 构建配置",
        "- `submission.schema.json` - 提交格式",
        "- `rtl/` - RTL 代码（只有 V）",
        "",
        "### 评分自检",
        "",
        "```bash",
        "# 运行 Repair Evaluator",
        "python -m rtlbench.export.evaluator \\",
        f"  --v-dir {export_dir}/sample_000001/rtl \\",
        f"  --repair-patch {benchmark_dir}/<sample>/patches/repair.diff \\",
        f"  --ground-truth {benchmark_dir}/<sample>",
        "```",
        ""
    ])

    return "\n".join(report_lines)
