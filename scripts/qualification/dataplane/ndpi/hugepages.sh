# Sourced by the isolated lab launcher. No persistent sysctl or boot changes.
# A pre-existing pool is never resized. Temporary reservation is opt-in and
# only for a dedicated VM with no existing pool or pending reservations.
hp_path=/sys/kernel/mm/hugepages/hugepages-2048kB
hp_initial=0
hp_restore=
hp_dir=
hp_args=()
hp_cleanup() {
    local rc=0
    if [[ -n $hp_dir ]];then
        rmdir -- "$hp_dir" || rc=1
    fi
    if [[ -n $hp_restore ]];then
        if [[ $(<"$hp_path/nr_hugepages") == "$hp_restore" &&
              $(<"$hp_path/free_hugepages") == "$hp_restore" &&
              $(<"$hp_path/resv_hugepages") == 0 ]];then
            echo "$hp_initial" >"$hp_path/nr_hugepages" || rc=1
            [[ $(<"$hp_path/nr_hugepages") == "$hp_initial" ]] || rc=1
            echo "HugeTLB restored pages=$(<"$hp_path/nr_hugepages")"
        else
            echo 'HugeTLB pool changed or still in use, check VM' >&2
            rc=1
        fi
    fi
    return "$rc"
}
hp_prepare() {
    if [[ ${GFW_LAB_SHARED_2M:-0} == 1 ]]; then
        # A separate, pre-provisioned 512 MiB partition of an existing
        # pool on a test gateway. Never resize or restore that pool here.
        [[ ${GFW_LAB_NATIVE:-0} == 1 && ${GFW_LAB_SMALL_PAGES:-0} == 0 &&
           ${GFW_LAB_RESERVE_2M:-0} == 0 && $(<"$hp_path/nr_hugepages") -ge 512 ]] || return 1
        exec 9>/run/gfw-native-2m.lock
        flock -n 9 || return 1
    elif [[ ${GFW_LAB_SMALL_PAGES:-0} == 1 ]]; then
        hp_args=(-e GFW_LAB_SMALL_PAGES=1)
        return
    else
        exec 9>/run/gfw-memif-2m.lock
        flock -n 9 || return 1
    fi
    [[ $(stat -fc %T /dev/hugepages) == hugetlbfs ]]
    grep -Eq '^Hugepagesize: +2048 kB$' /proc/meminfo
    hp_initial=$(<"$hp_path/nr_hugepages")
    local needed=256
    if [[ ${GFW_LAB_RESERVE_2M:-0} == 1 && $hp_initial == 0 ]]; then
        [[ $(<"$hp_path/resv_hugepages") == 0 && $(<"$hp_path/free_hugepages") == 0 ]]
        awk '/^MemAvailable:/{ok=$2>12582912} END{exit !ok}' /proc/meminfo
        # A partial allocation is possible. Record the actual pool size
        # before running the EXIT trap, even on a signal during the write.
        local interrupted=0 failed=0
        trap 'interrupted=1' INT TERM HUP
        echo "$needed" >"$hp_path/nr_hugepages" || failed=1
        hp_restore=$(<"$hp_path/nr_hugepages")
        trap 'exit 130' INT TERM HUP
        if ((interrupted));then exit 130;fi
        if ((failed));then return 1;fi
    fi
    local free reserved
    free=$(<"$hp_path/free_hugepages")
    reserved=$(<"$hp_path/resv_hugepages")
    if ((free-reserved < needed)); then
        echo "Need $needed free 2 MiB pages for VPP buffers and DPDK" >&2
        return 1
    fi
    hp_dir=$(mktemp -d /dev/hugepages/gfw-ips.XXXXXXXX)
    hp_args=(--cap-add=IPC_LOCK -v "$hp_dir:/dev/hugepages:rw")
    echo "HugeTLB 2 MiB free=$free reserved=$reserved"
}
