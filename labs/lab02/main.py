"""Точка входу ЛР №2: команди demo та analyze."""

import argparse
import sys

from labs.lab02 import task1, task2


def build_parser() -> argparse.ArgumentParser:
    """Створює CLI-парсер."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab02.main",
        description="ЛР №2: демонстрація ООП і монітор SSL-сертифікатів",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    subcommands.add_parser("demo", help="демонстрація класів із завдання 1")
    analyze_parser = subcommands.add_parser(
        "analyze",
        help="аналіз термінів дії SSL/TLS-сертифікатів",
    )
    task2.add_arguments(analyze_parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Розбирає аргументи й запускає потрібне завдання."""
    args = build_parser().parse_args(argv)
    if args.command == "demo":
        task1.demo()
        return 0
    return task2.run(args)


if __name__ == "__main__":
    sys.exit(main())
