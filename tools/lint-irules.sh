#!/usr/bin/env bash
#
# Reject Tcl constructs that TMM cannot run.
#
# iRules execute in TMM's embedded Tcl, which is 8.4-era. Every command added
# in Tcl 8.5+ is missing, and a desktop tclsh (8.6) runs them happily, so the
# test suite cannot catch them. The BIG-IP only reports them at iRule load
# time, after the template is already on the box:
#
#   01070151:3: Rule [...] error: ...: error: [undefined procedure: dict][...]
#
# This lint moves that failure to CI. It is a denylist of constructs known to
# be missing, not a Tcl parser. A false negative costs a lab round-trip and a
# false positive would block a legitimate merge.
#
# tests/*.tcl are not linted. They run in tclsh, never on TMM, and
# legitimately use puts, source and rename.
#
# Usage: tools/lint-irules.sh [file ...]
#        (defaults to every iRule the template embeds: iRules/ and HSSR/)
set -euo pipefail

# Tcl 8.5+/8.6+ commands (TMM has none of them), then commands TMM omits because
# it has no filesystem, stdio, or event loop of its own.
BANNED='dict|lassign|lreverse|lrepeat|apply|chan|try|throw|coroutine|yield|puts|exec|open|socket|glob|cd|pwd|vwait|update|trace|source|lmap|lseq|tailcall|yieldto|zlib|timerate|lremove|lpop|lprepend|ledit|unload|oo::[a-z]+'

# Forms that are not a bare command: a subcommand, an option or an expr operator.
# CMD is command position; EXPR is "inside the first braces of expr, if, elseif or while".
# All ERE, so macOS's BSD grep takes them as GNU grep does. Each is Tcl 8.5 or later.
CMD='(^|[][{;])[[:space:]]*'
EXPR_OPEN='(^|[^[:alnum:]_])(expr|if|elseif|while)[[:space:]]*\{'
EXPR="${EXPR_OPEN}[^}]*"
FORMS=(
  "${CMD}tcl::[a-z]+[^[:space:]]*[[:space:]]"
  "${CMD}string[[:space:]]+(cat|reverse|insert)[[:space:]]"
  "${CMD}string[[:space:]]+is[[:space:]]+(entier|wideinteger|list|dict)[[:space:]]"
  "${CMD}namespace[[:space:]]+(ensemble|path|upvar|unknown)[[:space:]]"
  "${CMD}info[[:space:]]+(frame|coroutine|errorstack|object|class)([^[:alnum:]_]|$)"
  "${CMD}clock[[:space:]]+(add|microseconds|milliseconds)([^[:alnum:]_]|$)"
  "${CMD}binary[[:space:]]+(encode|decode)[[:space:]]"
  "${CMD}file[[:space:]]+tempfile([^[:alnum:]_]|$)"
  "${CMD}interp[[:space:]]+(limit|bgerror|cancel)([^[:alnum:]_]|$)"
  "${CMD}encoding[[:space:]]+dirs([^[:alnum:]_]|$)"
  "${CMD}array[[:space:]]+default[[:space:]]"
  "${CMD}lsearch[[:space:]]([^]{};]*[[:space:]])?-(stride|bisect|index|subindices|nocase)[[:space:]]"
  "${CMD}lsort[[:space:]]([^]{};]*[[:space:]])?-(stride|indices|nocase)[[:space:]]"
  "${CMD}switch[[:space:]][^]{};]*-(matchvar|indexvar|nocase)[[:space:]]"
  "${CMD}regsub[[:space:]][^]{};]*-command[[:space:]]"
  "${CMD}return[[:space:]]([^]{};]*[[:space:]])?-(options|level|errorstack|errorline)[[:space:]]"
  "${EXPR}[[:space:]](in|ni)[[:space:]]"
  "${EXPR}[^*]\*\*[^*]"
  "${EXPR_OPEN}([^}]*[^[:alnum:]_])?(entier|isqrt|bool)\("
  "(^|[^[:alnum:]_])for[[:space:]]*\{[^}]*\}[[:space:]]*\{[^}]*[[:space:]](in|ni)[[:space:]]"
)

# A plain glob rather than mapfile, which macOS's bash 3.2 does not have.
# "$#" rather than "${#files[@]}", which is an unbound-variable error on an
# empty array there under set -u.
if [ "$#" -gt 0 ]; then
  files=("$@")
else
  files=(iRules/*.tcl HSSR/*.tcl)
fi

status=0

for f in "${files[@]}"; do
  # grep's "no such file" would read as "no hits" below. Run from outside the
  # repository root, the unmatched glob arrives here as a literal pattern.
  if [ ! -f "$f" ]; then
    echo "::error::lint-irules: no such file: $f (run it from the repository root)"
    status=1
    continue
  fi

  # Only whole-line comments are stripped. A trailing "# ..." cannot be
  # removed safely because a # inside a string or regex is not a comment.
  # Command position is what makes dict a command rather than a word: start
  # of line, or right after [ { ; or ]. That keeps prose like "dictionary"
  # in comments from matching.
  if hits=$(grep -nE "(^|[][{;])[[:space:]]*($BANNED)[[:space:]]" "$f" \
            | grep -vE '^[0-9]+:[[:space:]]*#' ); then
    echo "::error file=$f::TMM cannot run these Tcl constructs (8.5+ or unsupported in iRules):"
    echo "$hits" | sed 's/^/  /'
    status=1
  fi

  # {*} argument expansion is 8.5 syntax, not a command, so it needs its own check.
  if hits=$(grep -nE '\{\*\}' "$f" | grep -vE '^[0-9]+:[[:space:]]*#'); then
    echo "::error file=$f::{*} argument expansion is Tcl 8.5 syntax and TMM cannot parse it:"
    echo "$hits" | sed 's/^/  /'
    status=1
  fi

  # Text inside "..." is not code: blank it so "logged in now" or "bad -level" cannot match.
  # Line numbers stay the same, and the hits are printed from the original file.
  blanked=$(sed 's/"[^"]*"/""/g' "$f")
  for form in "${FORMS[@]}"; do
    if nums=$(printf '%s\n' "$blanked" | grep -nE "$form" | grep -vE '^[0-9]+:[[:space:]]*#' | cut -d: -f1 | paste -sd'|' -); then
      echo "::error file=$f::TMM's Tcl 8.4 lacks this command, subcommand, option or operator:"
      grep -n '' "$f" | grep -E "^($nums):" | sed 's/^/  /'
      status=1
    fi
  done
done

if [ "$status" -eq 0 ]; then
  echo "iRule lint: no TMM-incompatible constructs found in ${#files[@]} file(s). ✔"
fi

exit "$status"
