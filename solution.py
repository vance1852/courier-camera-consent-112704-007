"""便捷入口；完整实现见 :mod:`desk`。"""

from desk import *  # noqa: F401,F403
from desk import Desk, build_parser, dumps, format_text_report, main

__all__ = ["Desk", "build_parser", "dumps", "format_text_report", "main"]


def solve(root: str | None = None, **kwargs):
    """返回一个根目录的完整值班报告。"""
    return Desk(root, **kwargs).report()


def evaluate(root: str | None = None, **kwargs):
    """``solve`` 的语义化别名。"""
    return solve(root, **kwargs)


def audit(root: str | None = None, **kwargs):
    """``solve`` 的语义化别名。"""
    return solve(root, **kwargs)


if __name__ == "__main__":
    raise SystemExit(main())
