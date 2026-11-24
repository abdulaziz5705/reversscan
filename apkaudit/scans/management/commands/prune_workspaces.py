"""
Remove analysis workspaces left behind by completed scans.

A scan that decompiles keeps its JADX output so finding detail pages can render
Java snippets. Nothing removed it, so on a busy instance the volume grows without
bound — a few hundred megabytes per decompiled APK. This command is the retention
policy, run from cron or `docker compose exec`.
"""
from __future__ import annotations

import shutil
from datetime import timedelta

from django.conf import settings
from django.core.management.base import BaseCommand
from django.utils import timezone

from apkaudit.scans.models import Scan


def _dir_size(path) -> int:
    total = 0
    for p in path.rglob("*"):
        try:
            if p.is_file():
                total += p.stat().st_size
        except OSError:
            continue
    return total


class Command(BaseCommand):
    help = "Delete analysis workspaces for scans older than --days."

    def add_arguments(self, parser):
        parser.add_argument("--days", type=int, default=7,
                            help="keep workspaces for scans finished within this many days")
        parser.add_argument("--dry-run", action="store_true",
                            help="report what would be removed without deleting")
        parser.add_argument("--orphans", action="store_true",
                            help="also remove workspace directories with no matching scan")

    def handle(self, *args, **opts):
        root = settings.WORKSPACE_ROOT
        if not root.exists():
            self.stdout.write("no workspace directory; nothing to do")
            return

        cutoff = timezone.now() - timedelta(days=opts["days"])
        removed = freed = kept = 0

        stale = Scan.objects.filter(finished_at__lt=cutoff).values_list("pk", flat=True)
        live_ids = set(Scan.objects.values_list("pk", flat=True))

        for entry in sorted(root.iterdir()):
            if not entry.is_dir():
                continue
            try:
                scan_id = int(entry.name.split("-")[-1] if entry.name.startswith("reveal-")
                              else entry.name)
            except ValueError:
                scan_id = None

            orphan = scan_id is None or scan_id not in live_ids
            expired = scan_id in set(stale)

            if not (expired or (orphan and opts["orphans"])):
                kept += 1
                continue

            size = _dir_size(entry)
            reason = "orphan" if orphan else f"older than {opts['days']}d"
            if opts["dry_run"]:
                self.stdout.write(f"would remove {entry.name} ({size / 1e6:.1f} MB, {reason})")
            else:
                shutil.rmtree(entry, ignore_errors=True)
                self.stdout.write(f"removed {entry.name} ({size / 1e6:.1f} MB, {reason})")
            removed += 1
            freed += size

        verb = "would free" if opts["dry_run"] else "freed"
        self.stdout.write(self.style.SUCCESS(
            f"{removed} workspace(s) {verb} {freed / 1e6:.1f} MB; {kept} kept"))
