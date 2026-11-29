import pathlib
p = pathlib.Path("megido_security/settings.py")
t = p.read_text()
# Force allow all
if "ALLOWED_HOSTS = ['*']" not in t:
    import re
    t = re.sub(r"ALLOWED_HOSTS\s*=\s*\[.*?\]", "ALLOWED_HOSTS = ['*']", t, flags=re.DOTALL)
    p.write_text(t)
    print("Fixed ALLOWED_HOSTS to ['*']")
