"""Reuse solved components whose complete input is unchanged within an M7 run."""

from collections import defaultdict
import hashlib

from networkx.utils import UnionFind


def components(vertices, edges):
    groups = UnionFind(vertices)
    for source, destination in edges:
        groups.union(source, destination)
    result = {}
    for group in groups.to_sets():
        key = min(group)
        result.update((vertex, key) for vertex in group)
    return result


class RoundSolverCache:
    def __init__(self):
        self.previous = None
        self.shared_digest = None
        self.fingerprints = {}

    def plan(self, facts, inputs, context_groups, relation_group):
        shared = hashlib.sha256()
        current = {group: hashlib.sha256() for group in context_groups.values()}
        for name in inputs:
            group_for = relation_group.get(name)
            if group_for is None:
                shared.update(repr((name, sorted(facts[name]))).encode())
                continue
            for row in sorted(facts[name]):
                group = group_for(row)
                current[group].update(repr((name, row)).encode())

        shared_digest = shared.digest()
        fingerprints = {group: digest.digest() for group, digest in current.items()}
        reused = {group for group, digest in fingerprints.items()
                  if shared_digest == self.shared_digest and self.fingerprints.get(group) == digest}
        contexts = {ctx for ctx, group in context_groups.items() if group in reused}
        return RoundPlan(self, relation_group, shared_digest, fingerprints, reused, contexts)


class RoundPlan:
    def __init__(self, cache, relation_group, shared_digest, fingerprints, reused, contexts):
        self.cache = cache
        self.relation_group = relation_group
        self.shared_digest = shared_digest
        self.fingerprints = fingerprints
        self.reused = reused
        self.contexts = contexts

    @property
    def has_pending(self):
        return not self.fingerprints or len(self.reused) < len(self.fingerprints)

    @property
    def stats(self):
        return dict(reused=len(self.reused), solved=len(self.fingerprints) - len(self.reused),
                    reused_contexts=len(self.contexts))

    def pending_rows(self, name, rows):
        group_for = self.relation_group.get(name)
        if not self.reused or group_for is None:
            return rows
        return (row for row in rows if group_for(row) not in self.reused)

    def restore(self, directory, relations):
        if not self.contexts:
            return
        for name in relations:
            filename = f"{name}.facts"
            with (self.cache.previous / filename).open("rb") as source, (directory / filename).open("ab") as target:
                for row in source:
                    if int(row.split(b"\t", 1)[0]) in self.contexts:
                        target.write(row)

    def publish(self, directory):
        self.cache.previous = directory
        self.cache.shared_digest = self.shared_digest
        self.cache.fingerprints = self.fingerprints
