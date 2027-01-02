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
requested=0
trap 'requested=1' TERM INT
/usr/bin/vpp -c "$1" &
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
