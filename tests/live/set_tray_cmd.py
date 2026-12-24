"""Đặt tray_command trong agent.json (cần admin). Đối số 'null' = trả về mặc định."""
import json
import sys

p = r"C:\ProgramData\OpenGuardKids\agent.json"
d = json.load(open(p, encoding="utf-8"))
d["tray_command"] = None if sys.argv[1] == "null" else sys.argv[1]
open(p, "w", encoding="utf-8").write(json.dumps(d, indent=2, ensure_ascii=False))
print("tray_command =", d["tray_command"])
