#!/usr/bin/env python3
"""Export the FastAPI contract without loading deployment secrets."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from app.core.api_settings import APISettings
from app.main import create_app


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    settings = APISettings(
        database_host="postgres",
        database_port=5432,
        database_name="asm",
        database_user="asm_api",
        database_password=None,
        api_token=None,
        allowed_hosts=("localhost",),
    )
    schema = create_app(settings).openapi()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(schema, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
