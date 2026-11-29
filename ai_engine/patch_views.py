import pathlib
p = pathlib.Path("ai_engine/views.py")
t = p.read_text()
print(t[:2000])
