"""
Backfill Finding.severity_rank.

Findings are written with bulk_create, which bypasses Model.save() — and save()
was the only place severity_rank was set. Every existing row therefore has rank 0,
so lists ordered by "-severity_rank" fell through to alphabetical rule-id order
and showed informational findings above critical ones. The writer now sets the
rank itself; this repairs the rows written before that fix.
"""
from django.db import migrations
from django.db.models import Case, IntegerField, Value, When

RANKS = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}


def backfill(apps, schema_editor):
    Finding = apps.get_model("findings", "Finding")
    Finding.objects.update(severity_rank=Case(
        *(When(severity=sev, then=Value(rank)) for sev, rank in RANKS.items()),
        default=Value(0),
        output_field=IntegerField(),
    ))


class Migration(migrations.Migration):
    dependencies = [("findings", "0003_initial")]
    operations = [migrations.RunPython(backfill, migrations.RunPython.noop)]
