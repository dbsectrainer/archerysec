#!/bin/bash
set -euo pipefail
exec uv run python manage.py runserver 0.0.0.0:8000
