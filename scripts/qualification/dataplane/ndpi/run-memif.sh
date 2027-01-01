#!/bin/bash
# Linux lab only. Pass a staged directory containing trusted test artifacts.
# Do not mount a host network or the host's runtime directory into either job.
set -euo pipefail
stage=${1:?usage: run-memif.sh /path/to/lab [rates]}
rates=${2:-100:60}
# A one-hour local run needs room for engine startup, draining and the
# full ClickHouse scan. The external relay keeps its separate short limit.
timeout_seconds=900
acl_extra=${GFW_LAB_ACL_EXTRA:-0}
[[ $acl_extra =~ ^(0|10000|100000|200000)$ ]]
lcp=${GFW_LAB_LCP:-0}
[[ $acl_extra == 0 || ( $lcp == 0 && ${GFW_LAB_NATIVE:-0} == 1 && ${GFW_LAB_IDENTITY:-0} == 1 ) ]]
[[ $lcp == 0 || $lcp == 1 ]]
if [[ $lcp == 1 ]];then
  # The rate generator uses a different topology with SNAT.
  [[ $rates == controls && ${GFW_LAB_NATIVE:-0} == 1 && ${GFW_LAB_REMOTE:-0} == 0 &&
     ${GFW_LAB_TX_WORKER:-off} == off && -z ${GFW_LAB_XSK_QUEUES:-} &&
     ${GFW_LAB_BURST:-0} == 0 && ${GFW_LAB_NATIVE_WAL:-0} == 1 && ${GFW_LAB_TLS:-0} == 1 ]]
  rates=''
elif [[ ${GFW_LAB_REMOTE:-0} == 0 ]];then
  read -ra stages <<< "$rates"
  [[ ${#stages[@]} -gt 0 && $rates != *$'\n'* ]]
  window=0
  for pair in "${stages[@]}"; do
    [[ $pair =~ ^([1-9][0-9]{0,4}):([1-9][0-9]{0,3})$ ]]
    ((BASH_REMATCH[1] <= 10000 && BASH_REMATCH[2] <= 3600))
    window=$((window + BASH_REMATCH[2] + 70))
  done
  ((window <= 4800))
  if ((window > 300)); then timeout_seconds=$((window + 2100)); fi
else
  # The host relay independently enforces the ordered, bounded profile list.
  [[ $rates != *$'\n'* ]]
  read -ra stages <<< "$rates"
  for stage_rate in "${stages[@]}"; do
    [[ $stage_rate =~ ^(10:1|100:(5|30)|250:(4|60)|350:30|400:30|500:(2|30)|750:15|1000:(1|5|15|30))$ ]]
  done
  ((${#stages[@]} > 0))
fi
native=${GFW_LAB_NATIVE:-0}
gso=${GFW_LAB_UDP_GSO:-0}
[[ $gso == 0 || ( $gso == 1 && $native == 1 && ${GFW_LAB_REMOTE:-0} == 1 ) ]]
tx_worker=${GFW_LAB_TX_WORKER:-off}
spread=${GFW_LAB_WAL_SPREAD:-0}
columns=${GFW_LAB_NATIVE_WAL:-0}
[[ $columns == 0 || ( $columns == 1 && $native == 1 ) ]]
db_spread=${GFW_LAB_DB_SPREAD:-0}
[[ $db_spread == 0 || ( $db_spread =~ ^(1|weighted)$ && $native == 1 && ${GFW_LAB_REMOTE:-0} == 1 ) ]]
pack=${GFW_LAB_PACK_WAL:-0}
zstd=${GFW_LAB_WAL_ZSTD:-0}
[[ $zstd == 0 || ( $zstd == 1 && $pack == 1 ) ]]
[[ $pack == 0 || ( $pack == 1 && $columns == 1 && ( ${GFW_LAB_REMOTE:-0} == 0 || ${GFW_LAB_PAIR:-0} == 1 ) ) ]]
grouping=${GFW_LAB_GROUP_WAL:-0}
[[ $grouping == 0 || ( $grouping == 1 && $columns == 1 && ${GFW_LAB_BURST:-0} == 1 && ${GFW_LAB_REMOTE:-0} == 1 ) ]]
delivery=${GFW_LAB_DELIVERY:-off}
wal_pair=${GFW_LAB_WAL_PAIR:-0}
wal_join=${GFW_LAB_WAL_JOIN:-0}
[[ $wal_join == 0 || ( $wal_join =~ ^(1|small|adjacent|adjacent-read)$ && $pack == 1 && $delivery =~ ^(bounded|adaptive)$ && $native == 1 ) ]]
# Keep both encoders off the NIC workers. The storage profile reassigns
# the helper before the first packet. It requires the larger measured ring.
[[ $wal_pair == 0 || ( $wal_pair == 1 && $pack == 1 && $spread == storage &&
   $delivery =~ ^(bounded|adaptive)$ && $native == 1 ) ]]
[[ $delivery == off || ( $delivery =~ ^(measure|bounded|adaptive)$ && $columns == 1 && $grouping == 0 &&
   ${GFW_LAB_BURST:-0} == 1 && ${GFW_LAB_REMOTE:-0} == 1 ) ]]
elastic=${GFW_LAB_RELAY_SPREAD:-0}
[[ $elastic == 0 || ( $native == 1 && ${GFW_LAB_REMOTE:-0} == 1 &&
   ( $elastic == 1 || ( $elastic == irq6 && $spread == 1 ) ) ) ]]
# Keep the external reader on CPU 6. Only move WAL and the verifier.
if [[ $spread == storage ]];then
 [[ $elastic == 0 && $db_spread == weighted && $columns == 1 ]]
fi
[[ $spread == 0 || ( $spread =~ ^(1|storage)$ && $native == 1 && ${GFW_LAB_SHARE:-0} == 1 &&
   ( $tx_worker != off || ( $spread == storage && ${GFW_LAB_PAIR:-0} == 1 ) ) ) ]]
[[ $tx_worker == off || ( $native == 1 && $tx_worker =~ ^(wan|both)$ ) ]]
index=${GFW_LAB_INDEX:-0}
capture=${GFW_LAB_HTTP_CAPTURE:-0}
tls=${GFW_LAB_TLS:-0}
host_index=${GFW_LAB_HOST:-0}
uri_index=${GFW_LAB_URI:-0}
feed=${GFW_LAB_FEED:-}
tcp_web=${GFW_LAB_TCP_WEB:-0}
flowbits=${GFW_LAB_FLOWBITS:-0}
[[ $flowbits == 0 || ( $flowbits == 1 && $tcp_web == 1 ) ]]
# A different image would invalidate byte-for-byte Feed qualification.
[[ $tcp_web == 0 || ( $tcp_web == 1 && $uri_index == 1 && $capture == 1 && -z $feed ) ]]
if [[ -n $feed ]];then
 [[ ( $feed == local || $feed =~ ^[0-9a-f]{64}$ ) && $uri_index == 1 && ${GFW_LAB_L7_COMPARE:-0} == 1 ]]
 [[ -s $stage/name-controls.rules && -s $stage/web-controls.rules && -s $stage/all.rules.gz ]]
 [[ $feed == local || -s $stage/et-open.zip ]]
fi
[[ $uri_index == 0 || ( $uri_index == 1 && $host_index == 8 ) ]]
pair=${GFW_LAB_PAIR:-0}
tx_ring=${GFW_LAB_TX_RING:-0}
[[ $tx_ring == 0 || ( $tx_ring == 1 && $pair == 1 && $tx_worker != off ) ]]
compare=${GFW_LAB_L7_COMPARE:-0}
profiles=${GFW_LAB_L7_HOSTS:-0}
apps=${GFW_LAB_L7_APPS:-}
cache=${GFW_LAB_L7_CACHE:-0}
defaults=${GFW_LAB_L7_DEFAULTS:-0}
[[ $defaults == 0 || ( $defaults == 1 && $cache == 1 ) ]]
[[ $cache == 0 || ( $cache == 1 && -n $apps ) ]]
[[ -z $apps || ( $profiles == 1 && ( $apps == services || $apps == categories ) ) ]]
[[ $profiles == 0 || ( $profiles == 1 && $compare == 1 && $host_index == 8 ) ]]
[[ $compare == 0 || ( $compare == 1 && $native == 1 && $pair == 1 && $columns == 1 &&
    ( $lcp == 1 || ${#stages[@]} == 1 ) ) ]]
[[ $pair == 0 || ( $pair =~ ^(1|control)$ &&
    ( $tx_worker == off || ( $pair == 1 && $compare == 1 && $host_index == 8 &&
      $uri_index == 1 && $spread == storage && ${GFW_LAB_REMOTE:-0} == 1 ) ) &&
    $host_index =~ ^[78]$ && ( ( ${GFW_LAB_SHARE:-0} == local && ${GFW_LAB_REMOTE:-0} == 0 ) ||
    ( ${GFW_LAB_SHARE:-0} == 1 && ${GFW_LAB_REMOTE:-0} == 1 && $compare == 1 && $grouping == 0 ) ) ) ]]
[[ $host_index == 0 || ( $host_index =~ ^[78]$ && $tls == 1 ) ]]
[[ $tls == 0 || ( $tls == 1 && $capture == 1 && $native == 1 && $index == 1 ) ]]
[[ $capture == 0 || ( $capture == 1 && $index == 1 && $native == 1 ) ]]
xsk=${GFW_LAB_XSK_QUEUES:-}
if [[ -n $xsk ]];then
 [[ $native == 1 && $xsk =~ ^(1|2|4|8)$ && ${GFW_LAB_SMALL_PAGES:-0} == 0 ]]
fi
[[ $index == 0 || ( $index == 1 && $native == 1 ) ]]
[[ $native == 0 || $native == 1 ]]
[[ ${GFW_LAB_REMOTE:-0} =~ ^[01]$ ]]
[[ ${GFW_LAB_IDENTITY:-0} == 0 || ( ${GFW_LAB_IDENTITY:-0} == 1 && ( $native == 1 || ( ${GFW_LAB_SHADOW:-0} == 1 && ${GFW_LAB_REMOTE:-0} == 0 ) ) ) ]]
[[ ${GFW_LAB_SHADOW:-0} == 0 || ${GFW_LAB_SHADOW:-0} == 1 ]]
if [[ ${GFW_LAB_SHADOW:-0} == 1 ]]; then
  test -x "$stage/linux-compiler"
  test -s "$stage/load.py"
fi
[[ $EUID == 0 && $stage == /* && $stage != / && $stage != *:* ]]
if [[ $native == 1 ]];then
 [[ ${GFW_LAB_SHADOW:-0} == 0 && ${GFW_LAB_IDENTITY:-0} == 1 ]]
 if [[ ${GFW_LAB_REMOTE:-0} == 1 ]];then
   [[ ${GFW_LAB_SHARE:-0} == 1 && ( $tx_worker != off || $pair == 1 ) && -z $xsk ]]
 else
   [[ ${GFW_LAB_SHARE:-0} == local ]]
 fi
 extra=(linux-compiler load.py)
 if [[ $index == 1 ]];then extra+=(all.rules.gz);fi
 engine_args=(-e GFW_LAB_NATIVE=1 -e GFW_LAB_PAIR="$pair" -e GFW_LAB_WAL=sendfile)
 if [[ $compare == 1 ]];then
   extra+=(l7-controls.py l7-replay.c src/gfw_l7.h src/gfw_ndpi.h)
   engine_args+=(-e GFW_LAB_L7_COMPARE=1)
 fi
 if [[ $profiles == 1 ]];then
   extra+=(l7.test ndpi-profiles.json)
   engine_args+=(-e GFW_LAB_L7_HOSTS=1 -e "GFW_LAB_L7_APPS=$apps" -e "GFW_LAB_L7_CACHE=$cache" -e "GFW_LAB_L7_DEFAULTS=$defaults")
 fi
 if [[ $lcp == 1 ]];then
   extra+=(routed.sh)
   engine_args+=(-e GFW_LAB_LCP=1 --device=/dev/net/tun --device=/dev/vhost-net)
 fi
else
 extra=(suricata memif.so ring.so memif.yaml all.rules.gz)
 engine_args=(-e ET_OPEN=1 -v "$stage/suricata:/usr/bin/suricata:ro")
fi
if [[ $uri_index == 1 ]];then extra+=(web-controls.rules);fi
for f in audit.test gfw_audit_plugin.so vpp-memif.sh rate.c direct.py "${extra[@]}";do
 [[ -s "$stage/$f" ]] || { echo "Missing $stage/$f" >&2;exit 1; }
done
source "$(dirname "$0")/hugepages.sh"
wal_disk=${GFW_LAB_WAL_DISK:-0}
[[ $wal_disk == 0 || ( $wal_disk == 1 && $delivery != off ) ]]
volume=${GFW_LAB_WAL_VOLUME:-0}
layout=${GFW_LAB_DB_LAYOUT:-off}
[[ $volume == 0 || ( $volume == 1 && $wal_disk == 1 ) ]]
[[ $layout == off || ( $layout =~ ^(base|batch|compact|sync|full)$ && $wal_disk == 1 ) ]]
codec=${GFW_LAB_DB_CODEC:-}
if [[ -n $codec ]];then
 [[ $layout == full && $columns == 1 && -s $stage/ddl.sql ]]
 source "$(dirname "$0")/wal-codec.sh"
 journal_ddl=$(gfw_codec_ddl "$codec" "$(<"$stage/ddl.sql")")
fi
if [[ $volume == 1 ]];then source "$(dirname "$0")/wal-volume.sh";fi
wal_dir=
run_dir=$(mktemp -d /run/gfw-memif.XXXXXXXX)
cleanup() {
 local rc=$? file id
 trap '' INT TERM HUP
 # On timeout the IPS container may still own pages. Release its mappings
 # before stopping the database and trying to restore the host's pool.
 for file in "$run_dir/engine" "$run_dir/database";do
   if [[ -s $file ]];then
     id=$(cat "$file" 2>/dev/null) || id=
     if [[ $id =~ ^[0-9a-f]{64}$ ]] && podman container exists "$id"; then
       podman stop --ignore -t 10 "$id" >/dev/null || rc=1
     fi
   fi
   if [[ -e $file ]];then unlink "$file" 2>/dev/null || [[ ! -e $file ]] || rc=1;fi
 done
 if [[ -n $wal_dir ]];then
   # Only an empty lab WAL may disappear. Leave unconfirmed segments intact.
   rmdir -- "$wal_dir" || { echo "Retained lab WAL $wal_dir" >&2;rc=1; }
 fi
 if [[ $volume == 1 ]];then wal_volume_close || rc=1;fi
 if [[ -f $run_dir/merge.xml ]];then unlink "$run_dir/merge.xml" || rc=1;fi
 rmdir -- "$run_dir" || rc=1
 hp_cleanup || rc=1
 exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
if [[ $wal_disk == 1 ]];then
 if [[ $volume == 1 ]];then
   wal_volume_open
   wal_dir=$(mktemp -d "$wal_mount/gfw-native-wal.XXXXXXXX")
   engine_args+=(-e GFW_LAB_WAL_BACKING="$wal_backing")
 else
   wal_dir=$(mktemp -d /var/tmp/gfw-native-wal.XXXXXXXX)
 fi
 [[ $(findmnt -no FSTYPE -T "$wal_dir") == ext4 ]]
 engine_args+=(-e GFW_LAB_WAL_DISK=1 -v "$wal_dir:/var/lib/gfw-vpp-wal:rw")
 echo 'GFW requested WAL ext4'
fi
hp_prepare
db_cpu=1
db_args=()
if [[ ${GFW_LAB_TX_CPU:-2} == 1 ]];then db_cpu=2;fi
[[ ${GFW_LAB_SHARE:-0} =~ ^(0|1|local)$ ]]
if [[ ${GFW_LAB_SHARE:-0} == local ]];then
 [[ ${GFW_LAB_REMOTE:-0} == 0 && ${GFW_LAB_TX_CPU:-2} == 1 ]]
 # Keep the database off the two VPP workers. No change to vCPU 0.
 db_cpu=4,5
elif [[ ${GFW_LAB_SHARE:-0} == 1 ]];then
 [[ ${GFW_LAB_REMOTE:-0} == 1 && ${GFW_LAB_TX_CPU:-2} == 2 ]]
 # Keep CPU 1 available to the external relay.
 db_cpu=4,5
 # Allow ClickHouse to use spare responder time. Leave the management
 # CPU, VPP workers, external receiver and IRQ-heavy CPU 6 untouched.
 if [[ $db_spread != 0 ]];then db_cpu=4,5,7;fi
 # Relative Linux scheduling weight only, no CPU quota. This setting
 # expires with the disposable database, even on a failed test.
 if [[ $db_spread == weighted ]];then db_args+=(--cpu-shares=128);fi
fi
echo "ClickHouse cores=$db_cpu"
if [[ $layout != off ]];then
 # Only this disposable DB. Keep merges and exact readback on for every variant.
 base=5 wide=10485760 fence=0 merge_sync=0
 if [[ $layout != base ]];then base=12;fi
 if [[ $layout =~ ^(compact|sync|full)$ ]];then wide=67108864;fi
 if [[ $layout == sync || $layout == full ]];then fence=1;fi
 if [[ $layout == full ]];then merge_sync=1;fi
 cat >"$run_dir/merge.xml" <<XML
<clickhouse><merge_tree>
  <merge_selector_base>$base</merge_selector_base>
  <min_bytes_for_wide_part>$wide</min_bytes_for_wide_part>
  <fsync_after_insert>$fence</fsync_after_insert>
  <fsync_part_directory>$fence</fsync_part_directory>
  <min_rows_to_fsync_after_merge>$merge_sync</min_rows_to_fsync_after_merge>
</merge_tree></clickhouse>
XML
 chmod 644 "$run_dir/merge.xml"
 db_args+=(-v "$run_dir/merge.xml:/etc/clickhouse-server/config.d/gfw-merge.xml:ro")
fi
if [[ $lcp == 1 ]];then
  # Only the blank network namespace shared by the test engine and DB.
  db_args+=(--sysctl net.ipv4.ip_forward=0 --sysctl net.ipv6.conf.default.addr_gen_mode=1)
fi
db=$(podman run --cidfile "$run_dir/database" --pull=never --network none --cpuset-cpus="$db_cpu" "${db_args[@]}" --memory=4g -d --rm docker.io/clickhouse/clickhouse-server:25.8)
sql(){ podman exec "$db" clickhouse-client -q "$1"; }
for i in {1..100}; do if sql "SELECT 1" >/dev/null 2>&1;then break; fi; sleep .3;done
sql "SELECT 1" >/dev/null
if [[ $layout != off ]];then
 settings=$(sql "SELECT countIf((name,value) IN (('merge_selector_base','$base'),('min_bytes_for_wide_part','$wide'),
   ('fsync_after_insert','$fence'),('fsync_part_directory','$fence'),
   ('min_rows_to_fsync_after_merge','$merge_sync'))) FROM system.merge_tree_settings")
 [[ $settings == 5 ]]
 pid=$(podman inspect -f '{{.State.Pid}}' "$db")
 cg=$(awk -F: '$1=="0"{print $3}' "/proc/$pid/cgroup")
 [[ $cg == /*"$db"* && -r /sys/fs/cgroup$cg/io.stat ]]
 engine_args+=(-v "/sys/fs/cgroup$cg/io.stat:/run/gfw-db-stat:ro" -e GFW_LAB_DB_IO=1)
 if [[ -n $codec ]];then
   # Init in the engine subsequently uses CREATE IF NOT EXISTS.
   sql "$journal_ddl"
   gfw_codec_check "$codec"
 fi
 echo "GFW DB layout=$layout base=$base wide=$wide fsync=$fence"
 echo "GFW DB merge_fsync_rows=$merge_sync"
fi
if [[ $db_spread != 0 ]];then
 actual=$(podman exec "$db" awk '/^Cpus_allowed_list:/{print $2}' /proc/self/status)
 [[ $actual == 4-5,7 ]]
 echo "Linux ClickHouse cpuset=$actual"
 if [[ $db_spread == weighted ]];then
   weight=$(podman exec "$db" cat /sys/fs/cgroup/cpu.weight)
   [[ $weight =~ ^[1-9][0-9]?$ ]]
   echo "Linux ClickHouse shares=128 weight=$weight"
 fi
fi
rc=0
lab_name=()
if [[ ${GFW_LAB_REMOTE:-0} == 1 ]];then lab_name=(--name gfw-hp25);fi
if [[ $capture == 1 ]];then
 pcap=$(mktemp "$stage/http.XXXXXXXX.pcap")
 echo "GFW HTTP evidence=${pcap##*/}"
 engine_args+=(-e GFW_LAB_HTTP_CAPTURE=1 -e GFW_LAB_FEED="$feed" -e GFW_LAB_HOST="$host_index" -e GFW_LAB_URI="$uri_index" -e GFW_LAB_TCP_WEB="$tcp_web" -e GFW_LAB_FLOWBITS="$flowbits" -v "$pcap:/tmp/gfw-http.pcap:rw")
fi
memlock=$((1024*1024*1024))
if [[ ${GFW_LAB_BURST:-0} == 1 ]];then
 # Both MAP_LOCKED RX rings (917504 frames × 2048 bytes each) and
 # normal allocations must fit even without CAP_IPC_LOCK.
 memlock=$((memlock + 2*917504*2048))
fi
timeout "$timeout_seconds" podman run --rm --pull=never "${lab_name[@]}" --cidfile "$run_dir/engine" --network "container:$db" "${hp_args[@]}" \
 --cpuset-cpus=1-7 --memory=7g --ulimit nofile=65536:65536 --ulimit "memlock=$memlock:$memlock" \
 --security-opt apparmor=unconfined --tmpfs /run/netns:rw,mode=755 \
 --cap-add=NET_ADMIN --cap-add=SYS_ADMIN --cap-add=NET_RAW \
 -e GFW_AUDIT_LAB=isolated -e GFW_DIRECT_LAB=1 -e GFW_AUDIT_ASYNC=1 -e GFW_PACKET_WAL=segments \
 -e GFW_TEST_NATIVE_PORT=9000 -e GFW_LAB_QUEUE_MODE="${GFW_LAB_QUEUE_MODE:-economy}" -e GFW_RATE_FLOWS=64 \
 -e GFW_LAB_SHARE="${GFW_LAB_SHARE:-0}" -e GFW_LAB_UDP_GSO="$gso" -e GFW_LAB_RELAY_SPREAD="$elastic" \
 -e GFW_IPS_QUEUES=2 -e GFW_LAB_INDEX="$index" -e GFW_LAB_TLS="$tls" -e GFW_RATE_MAPS=1 "${engine_args[@]}" \
 -e GFW_LAB_WAL_PAIR="$wal_pair" -e GFW_LAB_WAL_JOIN="$wal_join" \
 -e GFW_LAB_XSK_QUEUES="$xsk" -e GFW_LAB_TX_WORKER="$tx_worker" -e GFW_LAB_TX_RING="$tx_ring" -e GFW_LAB_WAL_SPREAD="$spread" -e GFW_LAB_NATIVE_WAL="$columns" -e GFW_LAB_DELIVERY="$delivery" -e GFW_LAB_GROUP_WAL="$grouping" -e GFW_LAB_WAL_ZSTD="$zstd" -e GFW_LAB_PACK_WAL="$pack" \
 -e GFW_LAB_BURST="${GFW_LAB_BURST:-0}" -e GFW_LAB_TX_CPU="${GFW_LAB_TX_CPU:-2}" \
 -e GFW_LAB_IDENTITY="${GFW_LAB_IDENTITY:-0}" -e GFW_LAB_REMOTE="${GFW_LAB_REMOTE:-0}" -e GFW_LAB_SHADOW="${GFW_LAB_SHADOW:-0}" \
 -e GFW_LAB_ACL_EXTRA="$acl_extra" -e RATES="$rates" -v "$stage:/lab:ro" --entrypoint /bin/bash \
 localhost/gfw-vpp:202nft /lab/vpp-memif.sh || rc=$?
if [[ $(sql 'EXISTS TABLE gfw_traffic_v1') == 1 ]]; then
 sql "SELECT direction, action, if(startsWith(rule,'acl'),'scale',rule) family,count(), uniqExact(rule)
 FROM gfw_traffic_v1 WHERE kind='vpp' GROUP BY direction,action,family ORDER BY direction,family"
fi
if [[ $native == 1 ]];then
 sql 'SYSTEM FLUSH LOGS'
 if [[ $delivery != off && $(sql "EXISTS TABLE system.part_log") == 1 ]];then
   sql "SELECT 'ClickHouse parts',toString(event_type),count(),sum(rows),sum(duration_ms),max(duration_ms)
     FROM system.part_log WHERE database='default' AND table='gfw_traffic_v1'
     AND event_type IN ('NewPart','MergeParts') GROUP BY event_type ORDER BY event_type"
   if [[ $layout != off ]];then
     sql "SELECT 'GFW part', toString(event_type), part_name, toUnixTimestamp64Micro(event_time_microseconds),
       duration_ms,rows,size_in_bytes,error
       FROM system.part_log WHERE database='default' AND table='gfw_traffic_v1'
       AND event_type IN ('NewPart','MergePartsStart','MergeParts') ORDER BY event_time_microseconds"
     sql "SELECT 'GFW active',part_type,count(),sum(rows),sum(bytes_on_disk)
       FROM system.parts WHERE database='default' AND table='gfw_traffic_v1' AND active GROUP BY part_type ORDER BY part_type"
   fi
 fi
 sql "SELECT 'ClickHouse query', multiIf(query_kind='Insert','insert',position(query,'vpp_ids')!=0,'sparse',position(query,'startsWith(event_id,')!=0,'range','other') stage,
 count(), sum(read_rows),sum(written_rows),sum(query_duration_ms),max(query_duration_ms)
 FROM system.query_log WHERE type='QueryFinish' AND is_initial_query AND position(query,'gfw_traffic_v1')!=0 GROUP BY stage ORDER BY stage"
 # Include CPU, scheduling and storage delays. Query elapsed times overlap
 # on parallel uploaders. Neither these counters nor the row totals replace
 # the ordered, byte-for-byte readback in the VPP WAL.
 sql "SELECT 'ClickHouse costs', if(query_kind='Insert','insert','verify') stage,
 sum(ProfileEvents['UserTimeMicroseconds']) user_us, sum(ProfileEvents['SystemTimeMicroseconds']) sys_us,
 sum(ProfileEvents['OSCPUWaitMicroseconds']) cpu_wait_us, sum(ProfileEvents['OSIOWaitMicroseconds']) io_wait_us,
 sum(ProfileEvents['DelayedInsertsMilliseconds']) delayed_ms,
 sum(ProfileEvents['InsertedBytes']) inserted_bytes, sum(result_bytes) result_bytes_total,
 sum(ProfileEvents['SelectedParts']) selected_parts
 FROM system.query_log WHERE type='QueryFinish' AND is_initial_query AND position(query,'gfw_traffic_v1')!=0
 AND (query_kind='Insert' OR (position(query,'PREWHERE at_ms BETWEEN')!=0 AND (position(query,'FORMAT RowBinary')!=0 OR position(query,'FORMAT Native')!=0)))
 GROUP BY stage ORDER BY stage"
fi
exit "$rc"
