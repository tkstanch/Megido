from django.contrib.auth import get_user_model
from notes.models import Note
User = get_user_model()
u = User.objects.first()
print(f"Using user {u.username} id={u.id}")

# Try plain create without encryption first to test DB
from django.db import connection
with connection.cursor() as cur:
    cur.execute("SELECT tablename FROM pg_tables WHERE tablename='notes_note'")
    print("Table exists:", cur.fetchone())

# Direct save
n = Note(owner=u, title="Test Secret", content="my_api_key=sk_live_123456")
n.save()
print(f"SAVED id={n.id}")

# Raw
with connection.cursor() as cur:
    cur.execute("SELECT id, title, left(content, 80) FROM notes_note ORDER BY id DESC LIMIT 1")
    row = cur.fetchone()
    print(f"RAW ROW: {row}")

# ORM decrypt
n2 = Note.objects.get(id=n.id)
print(f"DECRYPTED: {n2.content}")
print(f"Total: {Note.objects.count()}")
