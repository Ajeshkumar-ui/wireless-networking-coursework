#!/usr/bin/env bash
set -euo pipefail
project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
lab_python=/home/ajesh/.venvs/mininet-wifi/bin/python
dry_run=false
if [[ ${1:-} == --dry-run ]]; then dry_run=true; shift; fi
task=${1:-}
[[ -n $task ]] || { echo 'Usage: run_task.sh [--dry-run] 1|2|3 [script arguments]' >&2; exit 2; }
shift
case "$task" in
  1) target="$project_dir/task1/task1_wifi.py" ;;
  2) target="$project_dir/task2/task2_sdn.py" ;;
  3) target="$project_dir/task3/task3_cloud.py" ;;
  *) echo 'Choose task 1, 2 or 3.' >&2; exit 2 ;;
esac
[[ -f $target ]] || { echo "Script is not prepared: $target" >&2; exit 2; }
gui=true
for argument in "$@"; do [[ $argument != --no-gui ]] || gui=false; done
display_value=${DISPLAY:-}
auth_value=${XAUTHORITY:-}
if [[ -z $auth_value && -n ${XDG_RUNTIME_DIR:-} ]]; then
  candidate="$XDG_RUNTIME_DIR/gdm/Xauthority"
  [[ ! -r $candidate ]] || auth_value=$candidate
fi
command=(sudo env "DISPLAY=$display_value" "XAUTHORITY=$auth_value"
  "XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-}" "LC_ALL=C" "$lab_python" "$target" "$@")
if $dry_run; then printf '%q ' "${command[@]}"; printf '\n'; exit 0; fi
[[ $(uname -s) == Linux ]] || { echo 'Run this inside the existing Ubuntu guest.' >&2; exit 2; }
[[ -x $lab_python ]] || { echo "Existing virtualenv interpreter missing: $lab_python" >&2; exit 2; }
if $gui; then
  [[ -n $display_value ]] || { echo 'Run in the Ubuntu GNOME terminal, or use --no-gui for diagnostics.' >&2; exit 2; }
  [[ -z $auth_value || -r $auth_value ]] || { echo 'XAUTHORITY is not readable in this session.' >&2; exit 2; }
fi
echo 'Starting the selected lab topology with the existing virtualenv interpreter.'
exec "${command[@]}"
