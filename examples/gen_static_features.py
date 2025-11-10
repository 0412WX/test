#!/usr/bin/env python3
import json
import os
from pathlib import Path


DEF_KEEP_KEYS = [
    "header_types", "headers", "parsers", "parse_vsets",
    "field_aliases", "force_arith", "calculations", "checksums",
]


def extract_features(full_json: dict) -> dict:
    parsers = full_json.get("parsers", [])
    header_types = full_json.get("header_types", [])
    headers = full_json.get("headers", [])
    checksums = full_json.get("checksums", [])

    features = {
        "has_variable_length_header": False,
        "has_checksums": bool(checksums),
        "has_parse_switching": False,
        "has_method_call": False,
        "has_lookahead": False,
        "has_shift_or_advance": False,
        "has_verify": False,
        "has_header_stack": False,
        "has_header_union_stack": False,
        "num_parse_states": 0,
    }

    for ht in header_types:
        if ht.get("length_exp") not in (None, "null"):
            features["has_variable_length_header"] = True
            break

    for h in headers:
        if h.get("is_stack"):
            features["has_header_stack"] = True
        if h.get("is_union_stack") or h.get("header_union_name"):
            features["has_header_union_stack"] = True

    for p in parsers:
        for st in p.get("parse_states", []):
            features["num_parse_states"] += 1
            key = st.get("transition_key", [])
            trans = st.get("transitions", [])
            if key and trans:
                features["has_parse_switching"] = True
            for op in st.get("parser_ops", []):
                opk = op.get("op")
                if opk == "method_call":
                    features["has_method_call"] = True
                if opk == "set" and any(param.get("type") == "lookahead" for param in op.get("parameters", [])):
                    features["has_lookahead"] = True
                if opk in ("shift", "advance"):
                    features["has_shift_or_advance"] = True
                if opk == "verify":
                    features["has_verify"] = True

    return features


def main():
    examples_dir = Path(__file__).resolve().parent
    for sub in sorted(p for p in examples_dir.iterdir() if p.is_dir()):
        full_dirs = sorted(sub.glob("*_full"))
        if not full_dirs:
            print(f"[SKIP] {sub.name} (no *_full)")
            continue
        json_paths = []
        for fd in full_dirs:
            # Collect *.json files and also handle the "json-as-directory" case (p4c creates a dir named *.json)
            json_paths.extend([p for p in fd.glob("**/*.json") if p.is_file()])
            for d in (p for p in fd.glob("**/*.json") if p.is_dir()):
                json_paths.extend([q for q in d.glob("*.json") if q.is_file()])
        if not json_paths:
            print(f"[SKIP] {sub.name} (no json)")
            continue
        # pick the first json (consistent with earlier tools)
        json_path = json_paths[0]
        try:
            full_json = json.loads(json_path.read_text())
        except Exception as e:
            print(f"[ERROR] {sub.name}: failed to read {json_path}: {e}")
            continue

        features = extract_features(full_json)

        # Write per-directory outputs
        out_json = sub / "parser_static_features.json"
        out_json.write_text(json.dumps(features, indent=2, ensure_ascii=False))

        lines = [
            f"# 静态特征概览 ({sub.name})\n",
            f"- num_parse_states: {features['num_parse_states']}",
            f"- has_variable_length_header: {features['has_variable_length_header']}",
            f"- has_parse_switching: {features['has_parse_switching']}",
            f"- has_checksums: {features['has_checksums']}",
            f"- has_method_call: {features['has_method_call']}",
            f"- has_lookahead: {features['has_lookahead']}",
            f"- has_shift_or_advance: {features['has_shift_or_advance']}",
            f"- has_verify: {features['has_verify']}",
            f"- has_header_stack: {features['has_header_stack']}",
            f"- has_header_union_stack: {features['has_header_union_stack']}",
            "",
        ]
        (sub / "parser_static_features.md").write_text("\n".join(lines))
        print(f"[OK] {sub.name}: {out_json}")


if __name__ == "__main__":
    main()


