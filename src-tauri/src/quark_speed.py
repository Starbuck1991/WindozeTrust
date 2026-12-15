"""Exact graph pruning and static parameter matching for Quark 26.10.1.

Only the isolated Quark process is patched. No depth limit, rule skip, or keyword
heuristic is introduced. Dynamic parameter resolution uses upstream unchanged.
"""
import importlib.metadata
from collections import deque


def descendants(apkinfo, parent):
    # A node can reach parent via upperfunc iff parent can reach it via
    # lowerfunc. Read the existing immutable DexTrace graph, avoiding copies.
    seen = {parent}
    pending = [parent]
    edges = apkinfo._calls_by_caller
    while pending:
        for callee, _offset in edges.get(pending.pop(), ()):
            if callee not in seen:
                seen.add(callee)
                pending.append(callee)
    return seen


def find_previous(original, self, base, parent, wrapper, visited_methods=None):
    if visited_methods is not None:
        # External callers may depend on the exact visited set.
        return original(self, base, parent, wrapper, visited_methods)

    callers = self.apkinfo.upperfunc(base)
    if callers is None:
        return
    if parent in callers:
        wrapper.append(base)
        return
    if not callers:
        return

    # Only keep the last parent's closure: both APIs are checked against the
    # same parent consecutively; no unbounded per-parent cache.
    cached = getattr(self, "_wt_last_descendants", None)
    if cached is None or cached[0] != parent:
        cached = (parent, descendants(self.apkinfo, parent))
        self._wt_last_descendants = cached
    reachable = cached[1]
    if base not in reachable:
        return

    # Reproduce upstream DFS order and its stop-at-direct-parent behavior.
    # An unreachable branch cannot contribute a wrapper or visit any
    # reachable node; pruning it preserves the ordered wrapper list.
    seen = {base}
    stack = [iter(callers)]
    while stack:
        node = next(stack[-1], None)
        if node is None:
            stack.pop()
            continue
        if node in seen or node not in reachable:
            continue
        seen.add(node)
        upstream = self.apkinfo.upperfunc(node)
        if upstream is None:
            continue
        if parent in upstream:
            wrapper.append(node)
        else:
            stack.append(iter(upstream))


def distinct_pairs(usage_table, first_info, second_info):
    from quark.core.struct.valuenode import MethodCall, BytecodeOps, iteratePriorCalls
    from quark.evaluator.pyeval import PyEval
    first_pattern = PyEval.get_method_pattern(*first_info)
    second_pattern = PyEval.get_method_pattern(*second_info)
    seen = set()
    # Same register/root order and breadth-first traversal as the original.
    # Yield the first occurrence of each second call; the original's repeats
    # cannot change existential static parameter matching.
    for register in usage_table.values():
        for value in register:
            for root in value.called_by_func:
                if id(root) in seen:
                    continue
                seen.add(id(root))
                queue = deque([root])
                while queue:
                    node = queue.popleft()
                    if isinstance(node, MethodCall):
                        if node.method == second_pattern:
                            for first in iteratePriorCalls(node):
                                if first.method == first_pattern:
                                    yield first, node
                        children = node.argumentNodes
                    elif isinstance(node, BytecodeOps):
                        children = node.operands
                    else:
                        children = ()
                    for child in children:
                        if id(child) not in seen:
                            seen.add(id(child))
                            queue.append(child)


def first_static_match(self, usage_table, first, second, first_keywords=None,
                       second_keywords=None, regex=False, parentMethod=None):
    def info(method):
        return method.class_name, method.name, method.descriptor
    first_cache, second_cache = {}, {}
    for a, b in distinct_pairs(usage_table, info(first), info(second)):
        if not first_keywords and not second_keywords:
            yield ((a, b), [])
            return
        matches = []
        if first_keywords is not None:
            if a not in first_cache:
                first_cache[a] = self.getMatchedKeywords(
                    a, first_keywords, regex=regex, parentMethod=parentMethod)
            matches.extend(first_cache[a])
        if second_keywords is not None:
            if b not in second_cache:
                second_cache[b] = self.getMatchedKeywords(
                    b, second_keywords, regex=regex, parentMethod=parentMethod)
            matches.extend(second_cache[b])
        if matches:
            yield ((a, b), matches)
            return


def install():
    from quark.core.quark import Quark
    from quark.core.dextraceapkinfo import DexTraceImp
    if (importlib.metadata.version("quark-engine"),
        importlib.metadata.version("dextrace")) != ("26.10.1", "26.9.1"):
        raise RuntimeError("Speed experiment requires pinned versions")
    original_previous = Quark.find_previous_method
    original_parameter = Quark.check_parameter

    def previous(self, base_method, parent_function, wrapper, visited_methods=None):
        if not isinstance(self.apkinfo, DexTraceImp):
            return original_previous(self, base_method, parent_function, wrapper, visited_methods)
        return find_previous(original_previous, self, base_method, parent_function,
                             wrapper, visited_methods)

    def parameter(self, *args, **kwargs):
        if self._dynamic_resolve or not isinstance(self.apkinfo, DexTraceImp):
            return original_parameter(self, *args, **kwargs)
        # Keep upstream check_parameter itself, including every wrapper pair,
        # evidence and side effect. Its consumer only calls next() on the
        # matching generator. Scope the alternate generator to that call.
        sentinel = object()
        old = vars(self).get("checkParameterOnSingleMethod", sentinel)
        self.checkParameterOnSingleMethod = (
            lambda *a, **kw: first_static_match(self, *a, **kw))
        try:
            return original_parameter(self, *args, **kwargs)
        finally:
            if old is sentinel:
                del self.checkParameterOnSingleMethod
            else:
                self.checkParameterOnSingleMethod = old

    Quark.find_previous_method = previous
    Quark.check_parameter = parameter


def self_test():
    from quark.core.quark import Quark
    from quark.core.struct.valuenode import MethodCall, Primitive, BytecodeOps
    from quark.core.struct.registerobject import RegisterObject
    from quark.evaluator.pyeval import PyEval
    from types import SimpleNamespace
    import random

    rng = random.Random(261001)
    class Graph:
        def __init__(self, edges):
            self._calls_by_caller = {x: [(y, i) for i, y in enumerate(ys)]
                                     for x, ys in edges.items()}
            self.upper = {x: set() for x in edges}
            for x, ys in edges.items():
                for y in ys:
                    self.upper[y].add(x)
        def upperfunc(self, x):
            return self.upper[x]
    class Reference:
        find_previous_method = Quark.find_previous_method
        def __init__(self, graph):
            self.apkinfo = graph
    for size in (1, 2, 5, 15, 50):
        for _ in range(120):
            g = Graph({x: [y for y in range(size) if rng.random() < .15]
                       for x in range(size)})
            ref = Reference(g)
            for _ in range(5):
                a, b = rng.randrange(size), rng.randrange(size)
                expected, actual = [], []
                ref.find_previous_method(a, b, expected)
                find_previous(Quark.find_previous_method, ref, a, b, actual)
                assert actual == expected, (a, b, expected, actual)

    first = ("Ltest;", "a", "()V")
    second = ("Ltest;", "b", "()V")
    other = ("Ltest;", "c", "()V")
    methods = [PyEval.get_method_pattern(*x) for x in (first, second, other)]
    as_method = lambda x: SimpleNamespace(class_name=x[0], name=x[1], descriptor=x[2])
    class ParamRef:
        _dynamic_resolve = False
        findMethodCallPairs = staticmethod(Quark.findMethodCallPairs)
        getMatchedKeywords = Quark.getMatchedKeywords
        checkParameterOnSingleMethod = Quark.checkParameterOnSingleMethod
    ref = ParamRef()
    for _ in range(200):
        nodes = [Primitive("alpha", None), Primitive("beta", None)]
        for i in range(30):
            children = tuple(rng.choices(nodes, k=rng.randrange(4)))
            nodes.append(MethodCall(rng.choice(methods), children) if i % 3
                         else BytecodeOps("{src0}", children, None))
        table = {}
        for reg in range(4):
            table[reg] = []
            for _ in range(4):
                value = RegisterObject(nodes[0])
                for root in rng.choices(nodes, k=5):
                    value.called_by_func = root
                table[reg].append(value)
        expected = list(dict.fromkeys(Quark.findMethodCallPairs(table, first, second)))
        assert list(distinct_pairs(table, first, second)) == expected
        for ka,kb,regex in [(None,None,False),(["alpha"],None,False),
                             ([],["absent"],False),(["a.*"],["beta"],True)]:
            old = next(ref.checkParameterOnSingleMethod(table, as_method(first),
                       as_method(second), ka, kb, regex), None)
            new = next(first_static_match(ref, table, as_method(first),
                       as_method(second), ka, kb, regex), None)
            assert old == new
    print("Speed equivalence: 3000 graph cases and 200 value graphs, exact wrapper/pair order")


if __name__ == "__main__":
    self_test()
