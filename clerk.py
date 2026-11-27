"""兼容性别名：值班员/案件台入口。

主要实现见 :mod:`desk`。
"""

from desk import *  # noqa: F401,F403
from desk import Desk as Clerk
from desk import Desk as CaseDesk
from desk import Desk as RecorderDesk
from desk import main

if __name__ == "__main__":
    raise SystemExit(main())
