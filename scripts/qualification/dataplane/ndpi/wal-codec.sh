#!/bin/bash
# Opt-in only. Callers own a private empty ClickHouse container and sql().
# Never ALTER live tables or change the Native and WAL data types.
gfw_codec_ddl() {
  local mode=$1 ddl=$2
  [[ $mode =~ ^(stock|ids|event|flow)$ && $ddl == 'CREATE TABLE IF NOT EXISTS gfw_traffic_v1 ('* ]] || return 2
  if [[ $mode == ids || $mode == event ]]; then
    [[ $ddl == *'event_id String,'* ]] || return 2
    ddl=${ddl/event_id String,/event_id String CODEC(ZSTD(1)),}
  fi
  if [[ $mode == ids || $mode == flow ]]; then
    [[ $ddl == *'flow_id String,'* ]] || return 2
    ddl=${ddl/flow_id String,/flow_id String CODEC(ZSTD(1)),}
  fi
  printf '%s' "$ddl"
}

gfw_codec_check() {
  local mode=$1 event=0 flow=0 proof expected
  [[ $mode =~ ^(stock|ids|event|flow)$ ]] || return 2
  if [[ $mode == ids || $mode == event ]]; then event=1; fi
  if [[ $mode == ids || $mode == flow ]]; then flow=1; fi
  proof=$(sql "SELECT 'GFW file db_codec', '$mode', count(),
      countIf(compression_codec!=''),
      countIf(name='event_id' AND type='String' AND compression_codec='CODEC(ZSTD(1))'),
      countIf(name='flow_id' AND type='String' AND compression_codec='CODEC(ZSTD(1))')
    FROM system.columns WHERE database='default' AND table='gfw_traffic_v1' FORMAT TSVRaw") || return 1
  printf -v expected 'GFW file db_codec\t%s\t28\t%d\t%d\t%d' "$mode" "$((event+flow))" "$event" "$flow"
  printf '%s\n' "$proof"
  [[ $proof == "$expected" ]]
}
