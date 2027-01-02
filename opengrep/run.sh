#!/usr/bin/env bash
# Runs the Opengrep rules in this directory, with a pinned Opengrep and pinned public
# rules, so a developer's machine, the pre-push hook and CI all agree.
#
#   opengrep/run.sh --self test     check hs-utils' own rules against their fixtures
#   opengrep/run.sh --self scan     scan hs-utils
#
# Without --self it works on the service in the current directory:
#
#   <hs-utils>/opengrep/run.sh test             check the service's own .opengrep/rules
#   <hs-utils>/opengrep/run.sh scan [args...]   scan the service with the shared rules
#                                               plus its own .opengrep/rules, if any
#
# Extra scan arguments go to opengrep, e.g. --sarif-output opengrep.sarif.
set -euo pipefail

# Update both checksums whenever the version changes.
OPENGREP_VERSION=v2.2.0
SHA256_X86_64=c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74
SHA256_AARCH64=135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca
# The public rules have no releases, so pin a commit.
PUBLIC_RULES_REF=f1d2b562b414783763fd02a6ed2736eaed622efa

# A git hook runs with GIT_DIR and friends set, which would redirect every git call here.
unset $(git rev-parse --local-env-vars)

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
cache=${XDG_CACHE_HOME:-$HOME/.cache}/hs-utils-opengrep
bin=$cache/opengrep-$OPENGREP_VERSION
public=$cache/public-rules-$PUBLIC_RULES_REF

install_opengrep() {
  [ -x "$bin" ] && return
  local arch sum tmp
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) arch=x86 sum=$SHA256_X86_64 ;;
    Linux-aarch64) arch=aarch64 sum=$SHA256_AARCH64 ;;
    *) echo "opengrep/run.sh: no pinned build for $(uname -s) $(uname -m)" >&2; exit 1 ;;
  esac
  mkdir -p "$cache"
  tmp=$(mktemp "$cache/download.XXXXXX")
  curl -fsSL --retry 3 -o "$tmp" \
    "https://github.com/opengrep/opengrep/releases/download/$OPENGREP_VERSION/opengrep_linux_$arch"
  echo "$sum  $tmp" | sha256sum -c --quiet -
  chmod +x "$tmp"
  mv "$tmp" "$bin"
}

fetch_public_rules() {
  [ -d "$public" ] && return
  local tmp
  mkdir -p "$cache"
  tmp=$(mktemp -d "$cache/rules.XXXXXX")
  git init -q "$tmp"
  git -C "$tmp" fetch -q --depth 1 https://github.com/opengrep/opengrep-rules "$PUBLIC_RULES_REF"
  git -C "$tmp" checkout -q FETCH_HEAD
  mv -T "$tmp" "$public"
}

self=false
if [ "${1:-}" = --self ]; then self=true; shift; fi
command=${1:-}
[ $# -gt 0 ] && shift

if $self; then
  cd "$here/.."
  own=(opengrep/rules opengrep/classes opengrep/internal)
  configs=(--config opengrep/rules/rust.yml --config opengrep/internal --exclude opengrep)
  targets=(src README.md CLAUDE.md docs)
else
  own=()
  configs=(--config "$here/rules")
  if [ -d .opengrep/rules ]; then
    own=(.opengrep/rules)
    configs+=(--config .opengrep/rules)
  fi
  # Rule classes this service opts into, one per line (see README.md).
  if [ -f .opengrep/classes ]; then
    while read -r c || [ -n "$c" ]; do
      case "$c" in ''|'#'*) continue ;; esac
      if [ ! -f "$here/classes/$c.yml" ]; then
        echo "opengrep/run.sh: no rule class '$c' in this hs-utils version" >&2
        exit 1
      fi
      configs+=(--config "$here/classes/$c.yml")
    done < .opengrep/classes
  fi
  # Migrations that have run can't be edited (sqlx checks each file's checksum at
  # startup), not even to silence a finding, so a service can list them here.
  if [ -f .opengrep/applied-migrations ]; then
    while read -r m; do
      if [ -n "$m" ]; then configs+=(--exclude "$m"); fi
    done < .opengrep/applied-migrations
  fi
  targets=()
  for t in src crates Dockerfile migrations config.json; do
    if [ -e "$t" ]; then targets+=("$t"); fi
  done
fi

case "$command" in
  test)
    install_opengrep
    for dir in ${own[@]+"${own[@]}"}; do "$bin" test --taint-intrafile "$dir"; done
    ;;
  scan)
    [ ${#targets[@]} -gt 0 ] || { echo "opengrep/run.sh: nothing to scan in $PWD" >&2; exit 1; }
    install_opengrep
    fetch_public_rules
    "$bin" scan --error --strict --taint-intrafile --enable-interfile --interfile-depth=-1 \
      --severity ERROR --severity WARNING \
      "${configs[@]}" --config "$public/rust" "$@" "${targets[@]}"
    ;;
  *)
    echo "usage: opengrep/run.sh [--self] test|scan [opengrep scan args...]" >&2
    exit 2
    ;;
esac
