#!/bin/bash
# Run VPP in the foreground (unix { nodaemon ... }). Signal the supervisor,
# never the VPP child. Its private control socket must match the config.
set -eu
umask 077
if [[ $# != 2 || $1 != /* || $2 != /* || ! -f $1 || -e $2 ]]; then
  echo 'usage: run-journal.sh /absolute/vpp.conf /absolute/private-cli.sock' >&2
  exit 2
fi
socket=$2
config=$1
unset GFW_JOURNAL_PLAN
# Resolve the inherited cpuset before VPP pins its main thread. A literal
# CPU stanza remains an explicit administrator override.
if grep -Eq '^[[:space:]]*cpu[[:space:]]*\{[[:space:]]*gfw-auto[[:space:]]*\}[[:space:]]*$' "$config"; then
  list=$(awk '/^Cpus_allowed_list:/{print $2}' /proc/self/status)
  cpus=()
  for span in ${list//,/ }; do
    for ((i=${span%-*};i<=${span#*-};i++)); do
      ((i==0)) || cpus+=("$i")
    done
  done
  (( ${#cpus[@]} >= 3 )) || { echo "GFW requires three CPUs besides management CPU 0" >&2; exit 1; }
  memory=$(awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo)
  quota=${#cpus[@]}
  if [[ -r /sys/fs/cgroup/memory.max ]]; then
    read -r cap </sys/fs/cgroup/memory.max
    if [[ $cap != max ]] && (( cap/1048576 < memory )); then memory=$((cap/1048576)); fi
  fi
  if [[ -r /sys/fs/cgroup/cpu.max ]]; then
    read -r cap period </sys/fs/cgroup/cpu.max
    if [[ $cap != max ]] && (( cap/period < quota )); then quota=$((cap/period)); fi
  fi
  (( quota >= 3 )) || { echo "GFW CPU quota too low" >&2; exit 1; }
  # First worker handles auxiliary work. The second owns all flow state.
  # The main thread can share a CPU with the background journal.
  main=${cpus[2]}
  workers=${cpus[0]},${cpus[1]}
  pool=$(IFS=,; echo "${cpus[*]:0:quota}")
  export GFW_JOURNAL_PLAN="$memory:$pool"
  umask 077
  config=$(mktemp "$(dirname "$socket")/startup.XXXXXXXX")
  trap 'rm -f -- "$config"' EXIT
  sed -E "s/^[[:space:]]*cpu[[:space:]]*\\{[[:space:]]*gfw-auto[[:space:]]*\\}[[:space:]]*$/cpu { main-core $main corelist-workers $workers }/" "$1" >"$config"
  echo "GFW auto workers=$workers main=$main pool=$pool memory_mib=$memory" >&2
fi
requested=0
trap 'requested=1' TERM INT
/usr/bin/vpp -c "$config" &
child=$!
code=0
if (( ! requested )); then wait "$child" || code=$?; fi
if (( ! requested )); then exit "$code"; fi
# A second service stop must not turn a slow database into a forced exit.
trap '' TERM INT
attempt=0
while kill -0 "$child" 2>/dev/null; do
  reply=
  if [[ -S $socket ]] && reply=$(timeout 8 /usr/bin/vppctl -s "$socket" gfw journal shutdown pid "$child" 2>/dev/null); then
    reply=${reply//$'\r'/}
    if [[ $reply =~ ^GFW\ shutdown\ pid=$child\ ports=down\ state=ready\ received=([0-9]+)\ durable=([0-9]+)\ confirmed=([0-9]+)\ flight=0\ lost=([0-9]+)\ fence=0$ &&
          ${BASH_REMATCH[1]} == "${BASH_REMATCH[2]}" && ${BASH_REMATCH[2]} == "${BASH_REMATCH[3]}" ]]; then
      echo "$reply" >&2
      kill -TERM "$child"
      wait "$child" || { code=$?; [[ $code == 143 ]] || exit "$code"; }
      exit 0
    fi
  fi
  if (( attempt % 40 == 0 )); then
    if [[ $reply == "GFW shutdown pid=$child ports=down state=waiting "* ]]; then
      echo "$reply" >&2
    else
      echo 'GFW waiting for a verified shutdown response from VPP' >&2
    fi
  fi
  attempt=$((attempt+1))
  sleep .25
done
echo 'GFW VPP exited before shutdown was verified' >&2
exit 1
