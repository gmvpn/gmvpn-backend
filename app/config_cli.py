import argparse

from app.config import Settings
from app.db import Database


def format_config_stats(stats):
    statuses = stats["statuses"]
    healthy = statuses.get("pass", 0)
    failed = statuses.get("fail", 0)
    errors = statuses.get("error", 0)
    inconclusive = statuses.get("inconclusive", 0)
    untested = statuses.get("unknown", 0)
    known_statuses = {"pass", "fail", "error", "inconclusive", "unknown"}
    other = sum(
        count for status, count in statuses.items()
        if status not in known_statuses
    )
    return "\n".join(
        [
            "📊 وضعیت کانفیگ‌ها",
            f"سالم: {healthy}",
            f"خراب: {failed}",
            f"خطای تست: {errors}",
            f"نامشخص: {inconclusive}",
            f"تست‌نشده: {untested}",
            *([f"سایر وضعیت‌ها: {other}"] if other else []),
            f"کل: {stats['total']}",
        ]
    )


def main():
    parser = argparse.ArgumentParser(prog="configs", description="Config status utilities")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("status", help="Show healthy, failed, untested, and total config counts")
    args = parser.parse_args()

    if args.command == "status":
        stats = Database(Settings.from_env()).get_config_stats()
        print(format_config_stats(stats))


if __name__ == "__main__":
    main()
