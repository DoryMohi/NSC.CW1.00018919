set -euo pipefail
PROJECT="$(pwd)"
WORK="$(mktemp -d)"
LOG="$PROJECT/evidence/reproduction_check.txt"

tar --exclude=./.venv --exclude=./.git --exclude=./keys --exclude='*.db' \
    --exclude='__pycache__' --exclude='.DS_Store' --exclude='*.docx' --exclude=./data/sample_records.csv \
    --exclude=./benchmarks/results --exclude=./evidence -cf - . | (cd "$WORK" && tar -xf -)
cd "$WORK" || exit 1

{
echo "Reproduction check (clean temporary copy)"
echo "Started: $(date)"
echo "Temporary copy: $WORK"
echo "System: $(uname -srm)"   # kernel name, release, machine type (no computer name)
echo "python3: $(python3 --version 2>&1)"
echo "Files copied: $(find . -type f | wc -l)"
echo
} > "$LOG"

PY=python3
run() {   # run <description> <command...> ; logs command, output, exit code
  echo "\$ $*" >> "$LOG"
  "$@" >> "$LOG" 2>&1
  code=$?
  echo "[exit code $code]" >> "$LOG"
  echo >> "$LOG"
  return $code
}

run python3 -m venv .venv
if run .venv/bin/python -m pip install -r requirements.txt; then
  PY=.venv/bin/python
else
  echo "NOTE: venv/pip install failed above; continuing with system python3 instead." >> "$LOG"
  echo >> "$LOG"
fi
run "$PY" -c "import sys, cryptography; print('python', sys.version.split()[0]); print('cryptography', cryptography.__version__)"
run "$PY" -m unittest discover -s tests -v
run "$PY" -m src.demo
run "$PY" -m src.real_data_demo
run "$PY" -m src.make_sample_data
run wc -l data/sample_records.csv
run "$PY" -m benchmarks.run_benchmark
run wc -l benchmarks/results/raw_timings.csv benchmarks/results/summary.csv
echo "Finished: $(date)" >> "$LOG"
echo "Log written to $LOG"
