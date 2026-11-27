"""一次性审计入口：``python3 audit.py [--json]``。"""

import sys

from desk import ROOT, Desk, dumps, format_text_report

if __name__ == "__main__":
    desk = Desk(ROOT)
    report = desk.report()
    if "--json" in sys.argv[1:]:
        print(dumps(report))
    else:
        print(format_text_report(report))
