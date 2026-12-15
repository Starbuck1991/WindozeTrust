"""Experimental exact graph-search optimization for Quark 26.10.1.
Not installed into the production application. No rules or depth are removed."""
import importlib.metadata


def find_intersection(self, first_method_set, second_method_set, depth=1):
    from quark.core.quark import MAX_SEARCH_LAYER
    if not first_method_set or not second_method_set:
        raise ValueError("Set is Null")
    first = set(first_method_set)
    second = set(second_method_set)
    frontier_first, frontier_second = first.copy(), second.copy()
    while True:
        result = first & second
        if result:
            return result
        depth += 1
        if depth > MAX_SEARCH_LAYER:
            return None

        def extend(seen, frontier):
            new = set()
            for method in frontier:
                callers = self.apkinfo.upperfunc(method)
                if callers:
                    new.update(callers)
            new.difference_update(seen)
            seen.update(new)
            return new

        frontier_first = extend(first, frontier_first)
        frontier_second = extend(second, frontier_second)
        if not frontier_first and not frontier_second:
            return None


def install():
    from quark.core.quark import Quark
    if importlib.metadata.version("quark-engine") != "26.10.1":
        raise RuntimeError("Graph optimization requires Quark 26.10.1")
    Quark.find_intersection = find_intersection


def self_test():
    from quark.core.quark import Quark, MAX_SEARCH_LAYER
    import random
    class Graph:
        def __init__(self, edges):
            self.edges = edges
        def upperfunc(self, method):
            return set(self.edges.get(method, ()))
    class Reference:
        find_intersection = Quark.find_intersection
        method_recursive_search = Quark.method_recursive_search
        def __init__(self, graph):
            self.apkinfo = graph
    rng = random.Random(20261215)
    for count in (1, 2, 5, 15, 50):
        for _ in range(250):
            graph = Graph({i: {j for j in range(count) if rng.random() < .18}
                           for i in range(count)})
            instance = Reference(graph)
            first = set(rng.sample(range(count), rng.randint(1, count)))
            second = set(rng.sample(range(count), rng.randint(1, count)))
            for depth in range(1, MAX_SEARCH_LAYER + 2):
                before = instance.find_intersection(first, second, depth)
                after = find_intersection(instance, first, second, depth)
                assert before == after, (count, depth, before, after)
    for a, b in ((set(), {1}), ({1}, set())):
        for fn in (Reference.find_intersection, find_intersection):
            try:
                fn(Reference(Graph({})), a, b)
            except ValueError:
                pass
            else:
                raise AssertionError("Expected empty-set error")
    print("Graph equivalence: 5000 randomized depth cases passed")


if __name__ == "__main__":
    self_test()
