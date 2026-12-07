- If `ovs-vsctl` works but Mininet reports "Generic Netlink family 'ovs_datapath' does not exist", the kernel module is missing (common in containers).

- Run with `--datapath user` (`sudo ./scripts/run_demo.sh single user`).

- Bandwidth shaping (TCLink) also needs the tc qdisc modules.
