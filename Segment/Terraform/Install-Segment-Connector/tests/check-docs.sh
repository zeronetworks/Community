#!/bin/sh
#
# Checks that the READMEs name every Terraform input, and that no removed
# input is still named in a README.
#
# For each folder under modules/ and examples/ that has a variables.tf:
#   - every variable "name" must appear in backticks (`name`) in that folder's README.md.
#   - every variable of a module (modules/*) must also appear in backticks in the
#     top-level README.md, because the top-level tables list the module inputs.
# Also fails when a README under the project still names a removed or renamed input.
#
# Offline. Needs only POSIX sh, grep, sed and find. Run it from any folder:
#   sh tests/check-docs.sh
#
# Exit code: 0 when no problem was found (prints OK); 1 otherwise.

set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
ROOT_README=$ROOT/README.md
PROBLEMS=0

# Counts and prints one problem. $1 = message.
problem() {
  echo "$1"
  PROBLEMS=$((PROBLEMS + 1))
}

# Succeeds when FILE contains `NAME` in backticks. $1 = name, $2 = file.
documented() {
  grep -F -q "\`$1\`" "$2"
}

# Prints the variable names declared in a variables.tf file. $1 = file.
variable_names() {
  sed -n 's/^variable "\([A-Za-z0-9_]*\)".*/\1/p' "$1"
}

# Checks one folder. $1 = folder relative to ROOT, $2 = "yes" for a module, "no" for an example.
check_dir() {
  dir=$1
  is_module=$2
  vars_file=$ROOT/$dir/variables.tf
  readme=$ROOT/$dir/README.md

  [ -f "$vars_file" ] || return 0
  if [ ! -f "$readme" ]; then
    problem "$dir: README.md is missing"
    return 0
  fi

  for name in $(variable_names "$vars_file"); do
    if ! documented "$name" "$readme"; then
      problem "$dir: variable $name is not documented"
    fi
    if [ "$is_module" = yes ] && ! documented "$name" "$ROOT_README"; then
      problem "$dir: variable $name is not documented in the top-level README.md"
    fi
  done
}

for base in modules examples; do
  for path in "$ROOT/$base"/*/; do
    [ -d "$path" ] || continue
    dir=$base/$(basename "$path")
    if [ "$base" = modules ]; then
      check_dir "$dir" yes
    else
      check_dir "$dir" no
    fi
  done
done

# Inputs that were removed or renamed. A README must not name them any more.
for name in installer_url_token_header asset_fqdn with_static_ip; do
  hits=$(find "$ROOT" -name README.md ! -path "$ROOT/tests/build/*" ! -path "*/.terraform/*" \
    -exec grep -l -w -F -- "$name" {} + 2>/dev/null || true)
  if [ -n "$hits" ]; then
    problem "$name is a removed or renamed input, but these READMEs still name it:"
    printf '%s\n' "$hits" | sed 's/^/  /'
  fi
done

if [ "$PROBLEMS" -gt 0 ]; then
  echo "DOCS CHECK FAILED: $PROBLEMS problem(s)."
  exit 1
fi
echo "OK"
