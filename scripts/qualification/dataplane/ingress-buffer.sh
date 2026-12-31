# Optional shaping at the isolated sources, BEFORE AF_PACKET. Throughput
# measured upstream of this qdisc is not firewall throughput.
test "${GFW_AUDIT_LAB:-}" = isolated && test "$$" = 1 || exit 2
test -e /run/netns/lan && test -e /run/netns/wan || exit 2
for side in lan wan;do
 ip netns exec "$side" tc qdisc add dev eth0 root tbf rate 80mbit burst 256kb limit 150000000
 ip netns exec "$side" tc -s qdisc show dev eth0
done
