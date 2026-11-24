"""
Test settings on SQLite, so the whole suite runs without Docker or PostgreSQL.

`config.settings.test` stays the canonical one — it is what CI runs and what
production resembles. This variant exists because the development machine has no
PostgreSQL, and a suite that can only be run inside a container is a suite that
gets run less often.

Nothing in the data model needs PostgreSQL: the JSON columns are Django's
portable `JSONField` and every index is a plain B-tree. Where that stops being
true — a GIN index on evidence, say — this file is where it shows up, as a
failure on the next run rather than as a surprise in production.

**It is not a substitute for the PostgreSQL run.** SQLite does not enforce
`max_length`, so a value too long for a column passes here and fails in
production; it is also laxer about types and about constraint timing. CI runs
both, and anything about to be released should be checked on `config.settings.test`.

    DJANGO_SETTINGS_MODULE=config.settings.test_sqlite pytest tests
"""
from .test import *  # noqa: F401,F403
from .test import VAR_DIR

# SQLite will not create the directory its file lives in, and reports "unable to
# open database file" rather than saying so.
VAR_DIR.mkdir(parents=True, exist_ok=True)

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": VAR_DIR / "test.sqlite3",
        "TEST": {"NAME": VAR_DIR / "test-run.sqlite3"},
    }
}
