#!/usr/bin/env python3
"""Keep openapi-typescript's recursive JSON union valid under strict tsc."""

from __future__ import annotations

import argparse
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    source = args.path.read_text(encoding="utf-8")
    marker = "export interface paths {"
    alias = (
        "export type ReconJsonValue = string | number | boolean | ReconJsonValue[] "
        "| { [key: string]: ReconJsonValue } | null;\n\n"
    )
    if marker not in source:
        raise RuntimeError("unexpected openapi-typescript output: paths interface missing")
    source = source.replace(marker, alias + marker, 1)
    old = """        JsonObject: {
            [key: string]: components[\"schemas\"][\"JsonValue\"];
        };
        JsonValue: string | number | boolean | components[\"schemas\"][\"JsonValue\"][] | {
            [key: string]: components[\"schemas\"][\"JsonValue\"];
        } | null;
"""
    new = """        JsonObject: {
            [key: string]: ReconJsonValue;
        };
        JsonValue: ReconJsonValue;
"""
    if old not in source:
        raise RuntimeError("unexpected openapi-typescript output: JSON union missing")
    args.path.write_text(source.replace(old, new, 1), encoding="utf-8")


if __name__ == "__main__":
    main()
