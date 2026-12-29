#!/bin/sh
# Creates the release signing keys, and signs and publishes releases.
# Run without arguments for help.
set -e
cd "$(dirname "$0")/.."
exec cargo run --quiet --locked --release -p cohort-release -- "$@"
