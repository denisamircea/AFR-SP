#!/usr/bin/env bash
# Runs every experiment of the paper and stores the raw outputs in results/ (prefix v2_).
set -e
cd "$(dirname "$0")"
mkdir -p results
python3 -c "import cryptography, sys; print('cryptography', cryptography.__version__, '| python', sys.version.split()[0])"
for s in 7 1 2 3; do
  echo "== afrsp_poc.py seed $s"
  python3 afrsp_poc.py --seed $s > results/v2_poc_seed$s.txt
  mv results.json results/v2_poc_seed$s.json
done
echo "== afrsp_gate.py --all"
python3 afrsp_gate.py --all | tee results/v2_gate.txt
mv gate_results.json results/v2_gate_results.json
echo "== afrsp_compare.py"
python3 afrsp_compare.py | tee results/v2_compare.txt
mv compare_results.json results/v2_compare_results.json
echo "Done. Outputs are in results/ (v2_*)."
