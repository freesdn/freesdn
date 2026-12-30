"""E1783: the database models are related to each other before a worker takes its first task.

An update that used up the memory of the machine made everything slow. The first query of a
new worker process ran into the time limit of its task while SQLAlchemy related the models. It
keeps such an error, so every later task of that process failed, for days if need be.
"""

import os
import subprocess
import sys
from pathlib import Path

_WORKER = """
from celery.signals import worker_init

from app.core.celery_app import celery_app
from app.db.base import Base

celery_app.loader.import_default_modules()
before = sum(mapper.configured for mapper in Base.registry.mappers)
answers = worker_init.send(sender=None)
left = [str(mapper) for mapper in Base.registry.mappers if not mapper.configured]
print("before", before, "left", left, "models", len(list(Base.registry.mappers)))
print("errors", [str(answer) for _, answer in answers if isinstance(answer, Exception)])
"""


def test_the_models_are_configured_when_the_worker_starts() -> None:
    result = subprocess.run(
        [sys.executable, "-c", _WORKER],
        cwd=Path(__file__).resolve().parents[2],
        env={**os.environ},
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stderr[-2000:]
    said = [line for line in result.stdout.splitlines() if line.startswith(("before", "errors"))]
    assert said[0].startswith("before 0 left [] models ")
    assert int(said[0].rsplit(" ", 1)[1]) > 100
    assert said[1] == "errors []"
