#!/usr/bin/env bash
set -euo pipefail

ROOT="/home/hsy/npu_workspace/BMV2/Parser"
EXAMPLES_DIR="$ROOT/examples"
BUILD_DIR="$ROOT/build"
EXE="$BUILD_DIR/test_parser"
RESULTS="$EXAMPLES_DIR/test_results.txt"

# Ensure binary exists
if [[ ! -x "$EXE" ]]; then
  echo "[INFO] Building test_parser ..."
  make -C "$ROOT" -s test_parser
fi

export LD_LIBRARY_PATH="$BUILD_DIR:${LD_LIBRARY_PATH:-}"

echo "# test_parser batch run results" > "$RESULTS"
echo "# time: $(date -Iseconds)" >> "$RESULTS"
echo >> "$RESULTS"

shopt -s nullglob

while IFS= read -r dir; do
  # Expect layout: <dir>/<name>.parser_only.json and <dir>/PCAP/<name>_100k.pcap
  json_file=$(find "$dir" -maxdepth 1 -type f -name "*.parser_only.json" | head -n1 || true)
  pcap_file=$(find "$dir/PCAP" -maxdepth 1 -type f -name "*.parser_only_100k.pcap" | head -n1 || true)

  name=$(basename "$dir")
  if [[ -n "${json_file:-}" && -n "${pcap_file:-}" ]]; then
    echo "[RUN] $name" | tee -a "$RESULTS"
    echo "JSON: $json_file" >> "$RESULTS"
    echo "PCAP: $pcap_file" >> "$RESULTS"
    set +e
    "$EXE" "$pcap_file" "$json_file" > "$dir/test_parser.out" 2>&1
    rc=$?
    set -e
    tail -n 5 "$dir/test_parser.out" >> "$RESULTS" || true
    echo "exit_code=$rc" >> "$RESULTS"
    echo >> "$RESULTS"
  else
    echo "[SKIP] $name (json or pcap missing)" | tee -a "$RESULTS"
  fi
done < <(find "$EXAMPLES_DIR" -mindepth 1 -maxdepth 1 -type d | sort)

echo "All done. Summary written to $RESULTS"


