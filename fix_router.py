import pathlib
p = pathlib.Path("ai_engine/scope_router.py")
t = p.read_text()
# Sort by CIDR prefix length - /16 before /8
t = t.replace(
    "for name, s in scopes.items():\n            for cidr in",
    "for name, s in sorted(scopes.items(), key=lambda x: -max([int(c.split('/')[1]) for c in x[1].get('match', {}).get('cidrs', ['0/0'])])):\n            for cidr in"
)
p.write_text(t)
print("fixed")
