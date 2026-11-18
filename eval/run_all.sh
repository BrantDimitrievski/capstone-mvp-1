#!/usr/bin/env bash
# runs the eval and compares against eval/baseline.json, so you can see if a change to the rules helped
# usage: BENCH=~/BenchmarkJava bash eval/run_all.sh           (samples + owasp, ~2 min)
#        FIX=1 BENCH=~/BenchmarkJava bash eval/run_all.sh     (also the 29 fix commits, slow)
#        JAR=path/to/other/secpipe.jar BENCH=... bash eval/run_all.sh   (test a different build, skips mvnw)
# exits 1 if a score got worse by more than 2 points. open eval/out/scoreboard.html for the full picture
set -uo pipefail

cd "$(dirname "$0")/.."

# rebuild so the scan uses the code you just changed
if [ -z "${JAR:-}" ] && [ -x ./mvnw ] && [ "${SKIP_BUILD:-0}" != "1" ]; then
    ./mvnw -q package -DskipTests || exit 1
fi

bash eval/run_samples.sh > /dev/null
if [ -n "${BENCH:-}" ]; then
    bash eval/mutate/run_mutations.sh > /dev/null
else
    echo "BENCH not set, skipping owasp (set it to your BenchmarkJava clone)"
fi
[ "${FIX:-0}" = "1" ] && bash eval/run_fix_commits.sh > /dev/null

python3 eval/summary.py --baseline eval/baseline.json
