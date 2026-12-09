"""Parse cluster topologies, validate uniform erasure stripe widths, and format pool volumes."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import re


@dataclass(frozen=True)
class Pool:
    nodes: int
    disks_per_node: int | None

    @property
    def total_drives(self) -> int | None:
        if self.disks_per_node is None:
            return None
        return self.nodes * self.disks_per_node

    @property
    def expression(self) -> str:
        if self.disks_per_node is None:
            return f"{self.nodes}n"
        return f"{self.nodes}x{self.disks_per_node}"


@dataclass(frozen=True)
class Topology:
    clusters: int
    pools: tuple[Pool, ...]

    @property
    def pool_count(self) -> int:
        return len(self.pools)

    @property
    def is_multipool(self) -> bool:
        return len(self.pools) > 1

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

    @property
    def expression(self) -> str:
        body = "+".join(pool.expression for pool in self.pools)
        if self.clusters == 1:
            return body
        if len(self.pools) > 1:
            return f"{self.clusters}*({body})"
        return f"{self.clusters}*{body}"

    def as_dict(self) -> dict:
        return {
            "expression": self.expression,
            "clusters": self.clusters,
            "pool_count": self.pool_count,
            "pools_per_cluster": [
                {"pool_index": index, "nodes": pool.nodes, "data_disks_per_node": pool.disks_per_node}
                for index, pool in enumerate(self.pools)
            ],
            "nodes_per_cluster": self.nodes_per_cluster,
            "total_nodes": self.nodes,
            "total_data_disks": self.data_disks,
        }


def default_stripe_width(total_drives: int) -> int:
    """Return RustFS's default erasure stripe width W for a pool's total drive count."""
    if type(total_drives) is not int or total_drives < 1:
        raise ValueError(f"Pool total drive count must be a positive integer; got {total_drives!r}.")
    if total_drives <= 16:
        return total_drives
    for width in range(16, 0, -1):
        if total_drives % width == 0:
            return width
    return 1


def default_standard_parity(stripe_width: int) -> int:
    """Return RustFS's default STANDARD erasure parity count M for a stripe width W."""
    if type(stripe_width) is not int or stripe_width < 1:
        raise ValueError(f"Stripe width must be a positive integer; got {stripe_width!r}.")
    if stripe_width == 1:
        return 0
    if stripe_width <= 3:
        return 1
    if stripe_width <= 5:
        return 2
    if stripe_width <= 7:
        return 3
    return 4


def validate_multipool_stripe_contract(
    topology: Topology,
    *,
    allow_mixed_stripe_width: bool = False,
) -> dict:
    """Validate RustFS's uniform erasure stripe-width expansion contract across pools.

    Every pool in a multi-pool cluster must resolve to the same default erasure stripe
    width W (for example, 4x4 [16], 4x8 [32 = 2x16], and 8x8 [64 = 4x16] all share W=16;
    3x2 [6] + 3x2 [6] share W=6). Fails closed on mixed-width layouts unless
    ``allow_mixed_stripe_width=True`` is explicitly requested.
    """
    if not topology.pools:
        raise ValueError("Topology must contain at least one pool.")
    pool_details: list[dict] = []
    for index, pool in enumerate(topology.pools):
        if pool.nodes < 1:
            raise ValueError(f"Pool {index} must request at least 1 node.")
        if pool.disks_per_node is None or pool.disks_per_node < 1:
            raise ValueError(f"Pool {index} must specify at least 1 data disk per node.")
        total_drives = pool.nodes * pool.disks_per_node
        width = default_stripe_width(total_drives)
        pool_details.append(
            {
                "pool_index": index,
                "nodes": pool.nodes,
                "disks_per_node": pool.disks_per_node,
                "total_drives": total_drives,
                "stripe_width": width,
                "erasure_sets": total_drives // width,
                "default_parity": default_standard_parity(width),
            }
        )
    widths = sorted({item["stripe_width"] for item in pool_details})
    uniform = len(widths) == 1
    if len(pool_details) > 1 and not uniform and not allow_mixed_stripe_width:
        summary = ", ".join(
            f"pool {item['pool_index']} ({item['nodes']}x{item['disks_per_node']} = "
            f"{item['total_drives']} drives -> W={item['stripe_width']})"
            for item in pool_details
        )
        raise ValueError(
            "Mixed erasure stripe widths across pools violate RustFS's uniform stripe-width "
            f"expansion contract: {summary}. Every pool must share the same stripe width W "
            "(for example, 3x2+3x2 [W=6], 4x4+4x4 [W=16], or 4x4+4x8+8x8 [W=16]). "
            "Adjust pool dimensions or pass --allow-mixed-stripe-width to override."
        )
    return {
        "uniform": uniform,
        "stripe_width": widths[0] if uniform else None,
        "observed_stripe_widths": widths,
        "overridden": bool(not uniform and allow_mixed_stripe_width),
        "pools": pool_details,
    }


def _pool_dimensions(pool: Pool | dict, pool_index: int) -> tuple[int, int]:
    if isinstance(pool, Pool):
        nodes = pool.nodes
        disks = pool.disks_per_node
    elif isinstance(pool, dict):
        nodes = pool.get("nodes") if pool.get("nodes") is not None else pool.get("nodes_per_cluster")
        disks = (
            pool.get("disks_per_node")
            if pool.get("disks_per_node") is not None
            else pool.get("data_disks_per_node")
        )
    else:
        raise ValueError(f"Unsupported pool entry at index {pool_index}: {type(pool).__name__}.")
    if type(nodes) is not int or nodes < 1:
        raise ValueError(f"Pool {pool_index} must have a positive integer node count.")
    if type(disks) is not int or disks < 1:
        raise ValueError(f"Pool {pool_index} must have a positive integer data disk count.")
    return nodes, disks


def format_pool_volume_expression(
    pool_index: int,
    nodes: int,
    disks_per_node: int,
    *,
    port: int = 9000,
    mount_prefix: str = "/mnt/rustfs-spot/disk",
    scheme: str = "http",
) -> str:
    """Format one pool's brace-expanded RUSTFS_VOLUMES token (e.g. http://p0n{1...4}:9000/data/rustfs{1...4})."""
    if type(pool_index) is not int or pool_index < 0:
        raise ValueError("pool_index must be a non-negative integer.")
    if type(nodes) is not int or nodes < 1:
        raise ValueError("nodes must be a positive integer.")
    if type(disks_per_node) is not int or disks_per_node < 1:
        raise ValueError("disks_per_node must be a positive integer.")
    if type(port) is not int or not (1 <= port <= 65535):
        raise ValueError("port must be an integer between 1 and 65535.")
    if scheme not in ("http", "https"):
        raise ValueError("scheme must be 'http' or 'https'.")
    if not isinstance(mount_prefix, str) or not mount_prefix.startswith("/"):
        raise ValueError("mount_prefix must be an absolute path prefix.")
    host_expr = f"p{pool_index}n1" if nodes == 1 else f"p{pool_index}n{{1...{nodes}}}"
    disk_expr = f"{mount_prefix}1" if disks_per_node == 1 else f"{mount_prefix}{{1...{disks_per_node}}}"
    return f"{scheme}://{host_expr}:{port}{disk_expr}"


def format_multipool_rustfs_volumes(
    pools: Sequence[Pool | dict],
    *,
    port: int = 9000,
    mount_prefix: str = "/mnt/rustfs-spot/disk",
    scheme: str = "http",
    active_pool_count: int | None = None,
) -> str:
    """Format a whitespace-separated multi-pool RUSTFS_VOLUMES expression for pools 0..active_pool_count-1."""
    pool_list = list(pools)
    if not pool_list:
        raise ValueError("At least one pool is required to format RUSTFS_VOLUMES.")
    count = len(pool_list) if active_pool_count is None else active_pool_count
    if type(count) is not int or not (1 <= count <= len(pool_list)):
        raise ValueError(f"active_pool_count must be between 1 and {len(pool_list)}; got {active_pool_count!r}.")
    tokens: list[str] = []
    for index in range(count):
        nodes, disks = _pool_dimensions(pool_list[index], index)
        tokens.append(
            format_pool_volume_expression(
                index,
                nodes,
                disks,
                port=port,
                mount_prefix=mount_prefix,
                scheme=scheme,
            )
        )
    return " ".join(tokens)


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
