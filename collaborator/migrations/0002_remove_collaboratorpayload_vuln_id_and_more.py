# CollaboratorPayload was deleted from models.py before it was ever
# created in 0001 - this migration is a no-op to keep history consistent.
from django.db import migrations

class Migration(migrations.Migration):
    dependencies = [
        ('collaborator', '0001_initial'),
        ('scanner', '0021_alter_exploitmedia_title'),
    ]
    operations = []
