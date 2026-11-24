"""
Call-graph reachability — stage 2 of the privacy engine.

The search runs **backwards from sinks**. DamFlow's result is that sinks are
markedly more reliably identified than sources (SuSi's source list is known to
over-report), so the single expensive traversal is spent on the reliable end: one
multi-source BFS over the reversed call graph gives every method that can reach
any sink. A source call site is then a flow candidate only if it falls in that
set, which is a dictionary lookup rather than a search per source.

Forward reachability from application entry points is computed the same way, and
is used to separate "this code runs" from "this code is present but orphaned".
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field

import networkx as nx

log = logging.getLogger(__name__)

DEFAULT_CUTOFF = 12

# Lifecycle methods that the platform, not the app, calls. Anything the framework
# can invoke is a root of execution.
LIFECYCLE_METHODS = {
    "activity": ("onCreate", "onStart", "onResume", "onNewIntent", "onActivityResult",
                 "onRestoreInstanceState", "onPostCreate"),
    "service": ("onCreate", "onStartCommand", "onStart", "onBind", "onHandleIntent",
                "onHandleWork", "onStartJob"),
    "receiver": ("onReceive",),
    "provider": ("onCreate", "query", "insert", "update", "delete", "call", "openFile"),
    "application": ("onCreate", "attachBaseContext"),
}
ALL_LIFECYCLE = {m for group in LIFECYCLE_METHODS.values() for m in group} | {
    "run", "call", "doInBackground", "onPostExecute", "onClick", "handleMessage",
    "onLocationChanged", "onSensorChanged", "onSuccess", "onResponse", "onNext",
}


@dataclass
class GraphIndex:
    graph: nx.DiGraph
    reverse: nx.DiGraph
    by_key: dict[tuple[str, str], list] = field(default_factory=dict)
    node_meta: dict[object, dict] = field(default_factory=dict)

    def key_of(self, node) -> tuple[str, str, str]:
        d = self.node_meta.get(node, {})
        return (d.get("classname", ""), d.get("methodname", ""), d.get("descriptor", ""))

    def label(self, node) -> str:
        c, m, desc = self.key_of(node)
        return f"{c}->{m}{desc}"

    def is_external(self, node) -> bool:
        return bool(self.node_meta.get(node, {}).get("external", False))

    def nodes_for(self, class_name: str, method_name: str) -> list:
        return self.by_key.get((class_name, method_name), [])


def build_index(call_graph: nx.DiGraph) -> GraphIndex:
    """
    Index the call graph by (class, method).

    Nodes are androguard EncodedMethod/ExternalMethod objects; their class and
    method names live in the node *attributes*, not on the object, so the mapping
    has to be built here rather than read per lookup.
    """
    idx = GraphIndex(graph=call_graph, reverse=call_graph.reverse(copy=False))
    for node, data in call_graph.nodes(data=True):
        idx.node_meta[node] = data
        key = (data.get("classname", ""), data.get("methodname", ""))
        idx.by_key.setdefault(key, []).append(node)
    return idx


def _multi_source_lengths(graph: nx.DiGraph, roots, cutoff: int) -> dict:
    roots = [r for r in roots if r in graph]
    if not roots:
        return {}
    try:
        return nx.multi_source_dijkstra_path_length(graph, roots, cutoff=cutoff)
    except Exception as exc:  # noqa: BLE001 — a malformed graph must not fail the scan
        log.debug("reachability traversal failed: %s", exc)
        return {}


def backward_from_sinks(index: GraphIndex, sink_nodes, cutoff: int = DEFAULT_CUTOFF) -> dict:
    """
    Every method that can reach at least one sink, mapped to its distance.

    One traversal of the reversed graph, per DamFlow: this is the cheap and
    reliable direction, so it is the one that gets done exhaustively.
    """
    return _multi_source_lengths(index.reverse, sink_nodes, cutoff)


def forward_from_entrypoints(index: GraphIndex, entry_nodes, cutoff: int = DEFAULT_CUTOFF) -> dict:
    """Every method the framework can eventually invoke, mapped to its distance."""
    return _multi_source_lengths(index.graph, entry_nodes, cutoff)


def find_entry_points(index: GraphIndex, component_classes: set[str]) -> list:
    """
    Roots of execution: lifecycle methods of declared components, plus anything
    androguard itself flagged as an entry point.
    """
    roots: list = []
    for node, data in index.graph.nodes(data=True):
        if data.get("external"):
            continue
        if data.get("entrypoint"):
            roots.append(node)
            continue
        cls = data.get("classname", "")
        meth = data.get("methodname", "")
        if cls in component_classes and meth in ALL_LIFECYCLE:
            roots.append(node)
        elif meth in ALL_LIFECYCLE and cls not in component_classes:
            # A callback on a non-component class (a Runnable, a listener) is still
            # framework-invoked, so it is a root even though no component declares it.
            roots.append(node)
    return roots


def shortest_call_path(index: GraphIndex, source_node, sink_nodes, cutoff: int = DEFAULT_CUTOFF):
    """
    One concrete caller chain from `source_node` to the nearest sink, for evidence.

    Returns a list of nodes, or None when no path within `cutoff` exists.
    """
    if source_node not in index.graph:
        return None
    try:
        lengths, paths = nx.single_source_dijkstra(index.graph, source_node, cutoff=cutoff)
    except Exception:  # noqa: BLE001
        return None
    best = None
    best_len = None
    for sink in sink_nodes:
        if sink in lengths and (best_len is None or lengths[sink] < best_len):
            best_len, best = lengths[sink], paths[sink]
    return best
