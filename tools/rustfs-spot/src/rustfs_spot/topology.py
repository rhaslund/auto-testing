"""Parse the topology without consulting the cloud account."""

from __future__ import annotations

from dataclasses import dataclass
import re


@dataclass(frozen=True)
class Pool:
    nodes: int
    disks_per_node: int | None


@dataclass(frozen=True)
class Topology:
    clusters: int
    pools: tuple[Pool, ...]

    @property
    def nodes_per_cluster(self) -> int:
        return sum(pool.nodes for pool in self.pools)

    @property
    def nodes(self) -> int:
        return self.clusters * self.nodes_per_cluster

    @property
    def data_disks(self) -> int | None:
        if any(pool.disks_per_node is None for pool in self.pools):
            return None
        return self.clusters * sum(pool.nodes * (pool.disks_per_node or 0) for pool in self.pools)

    def as_dict(self) -> dict:
        return {
            "clusters": self.clusters,
            "pools_per_cluster": [
                {"nodes": pool.nodes, "data_disks_per_node": pool.disks_per_node}
                for pool in self.pools
            ],
            "nodes_per_cluster": self.nodes_per_cluster,
            "total_nodes": self.nodes,
            "total_data_disks": self.data_disks,
        }


def parse_topology(expression: str, default_disks: int | None = None) -> Topology:
    body = expression.strip()
    repeated = re.fullmatch(r"([1-9][0-9]*)\s*\*\s*(.+)", body)
    clusters = 1
    if repeated:
        count, body = repeated.groups()
        clusters = int(count)
        if body.startswith("(") and body.endswith(")"):
            body = body[1:-1].strip()

    pools = []
    for term in body.split("+"):
        match = re.fullmatch(r"([1-9][0-9]*)\s*(?:[xX×]\s*([1-9][0-9]*)|[nN](?:\s*([1-9][0-9]*)\s*[dD])?)", term.strip())
        if not match:
            raise ValueError(f"Invalid topology term {term.strip()!r}. Use NxM, NnMd, or Nn with a disk default.")
        count, disks, node_disks = match.groups()
        disk_count = disks or node_disks
        pools.append(Pool(int(count), int(disk_count) if disk_count else default_disks))
    return Topology(clusters, tuple(pools))
