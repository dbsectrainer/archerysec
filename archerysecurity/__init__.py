"""ArcherySec project package.

Importing the Celery application here ensures task decorators are bound to the
same app that workers start with.
"""

from .celery import app as celery_app

__all__ = ("celery_app",)
