#!/usr/bin/env python3
"""
Legacy monitor for the old ``cases/`` layout.

New experiments (``data/<timestamp>/``) are delivered automatically by
``rtlbench agents run``; prefer that path for new work.

使用方法:
    python scripts/monitor_and_export.py \
        --run-dir <legacy-agent-run> \
        --case-id cases/ip_01 \
        --benchmark-dir <output> \
        --export-dir <public-output>
"""
import argparse
import sys
from pathlib import Path

# 添加 src 到路径
sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from rtlbench.export.automation import monitor_and_export_cvr_sample, generate_final_report


def main():
    parser = argparse.ArgumentParser(description='监控并导出 C/V/R 样本')
    parser.add_argument('--run-dir', type=Path, required=True, help='Agent 运行目录')
    parser.add_argument('--case-id', type=str, default='cases/ip_01', help='Case ID')
    parser.add_argument('--benchmark-dir', type=Path, required=True, help='Benchmark 输出目录')
    parser.add_argument('--export-dir', type=Path, required=True, help='公开样本导出目录')
    parser.add_argument('--poll-interval', type=int, default=30, help='轮询间隔（秒）')
    parser.add_argument('--max-wait', type=int, default=3600, help='最大等待时间（秒）')

    args = parser.parse_args()

    # 监控并导出
    result = monitor_and_export_cvr_sample(
        run_dir=args.run_dir,
        case_id=args.case_id,
        benchmark_dir=args.benchmark_dir,
        export_dir=args.export_dir,
        poll_interval=args.poll_interval,
        max_wait=args.max_wait
    )

    print("\n" + "="*60)
    print("最终结果:")
    print("="*60)

    if result['success']:
        print("✅ 成功产出 C/V/R 样本！")
        print(f"   Benchmark 样本: {result.get('sample_dir', 'N/A')}")
        print(f"   公开任务: {result.get('task_dir', 'N/A')}")

        # 生成报告
        report = generate_final_report(args.benchmark_dir, args.export_dir)
        report_file = args.benchmark_dir / 'REPORT.md'
        report_file.parent.mkdir(parents=True, exist_ok=True)
        report_file.write_text(report)
        print(f"\n📊 报告已生成: {report_file}")

        return 0
    else:
        print(f"❌ 失败: {result.get('failure_reason', 'unknown')}")
        print(f"   状态: {result.get('status', 'unknown')}")
        print(f"   阶段: {result.get('stage', 'unknown')}")
        return 1


if __name__ == '__main__':
    sys.exit(main())
