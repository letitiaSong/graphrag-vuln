# -*- coding: utf-8 -*-
"""一个够用的 OpenCypher 子集解析/执行引擎（本地后端）。

支持：
  MATCH [p=](a:Label {k:$v})-[r:REL*1..3]->(b) [, ...]  [WHERE ...]
  RETURN [DISTINCT] expr [AS x], ...  [ORDER BY x [ASC|DESC]] [SKIP n] [LIMIT n]
  shortestPath((a)-[*..6]-(b))
聚合：count / count(DISTINCT) / collect / avg / max / min / sum
函数：labels, length, nodes, relationships, substring, toLower, toUpper, toInteger,
      toString, round, coalesce, size
目的是让"同一批 Cypher 既能在 TuGraph 跑，也能离线跑通"，因此刻意限制在
TuGraph 同样支持的语法范围内。
"""
import re

# =====================================================================  词法
TOKEN_RE = re.compile(r"""
    (?P<ws>\s+)
  | (?P<param>\$[A-Za-z_]\w*)
  | (?P<num>-?\d+\.\d+|-?\d+)
  | (?P<str>'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")
  | (?P<op><>|<=|>=|->|\.\.|=~|[-+*/<>=])
  | (?P<punct>[()\[\]{}:,.|])
  | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<other>\S)
""", re.X)


class Token:
    __slots__ = ("kind", "val")

    def __init__(self, kind, val):
        self.kind = kind
        self.val = val

    def __repr__(self):
        return "%s(%r)" % (self.kind, self.val)


def tokenize(s):
    out, i = [], 0
    while i < len(s):
        m = TOKEN_RE.match(s, i)
        if not m:
            break
        i = m.end()
        kind = m.lastgroup
        val = m.group()
        if kind == "ws":
            continue
        if kind == "str":
            val = bytes(val[1:-1], "utf-8").decode("unicode_escape")
            out.append(Token("str", val))
        elif kind == "num":
            out.append(Token("num", float(val) if "." in val else int(val)))
        elif kind == "param":
            out.append(Token("param", val[1:]))
        else:
            out.append(Token(kind, val))
    out.append(Token("eof", None))
    return out


KEYWORDS = {"MATCH", "WHERE", "RETURN", "ORDER", "BY", "ASC", "DESC", "LIMIT", "SKIP",
            "DISTINCT", "AND", "OR", "NOT", "IN", "CONTAINS", "STARTS", "WITH", "ENDS",
            "IS", "NULL", "AS", "TRUE", "FALSE", "OPTIONAL"}


# =====================================================================  语法树
class P:
    """解析器。"""

    def __init__(self, text):
        self.toks = tokenize(text)
        self.i = 0

    # --- 基础
    def peek(self, k=0):
        return self.toks[self.i + k]

    def next(self):
        t = self.toks[self.i]
        self.i += 1
        return t

    def at(self, val):
        t = self.peek()
        return t.val is not None and str(t.val).upper() == val.upper() and t.kind in ("ident", "op", "punct")

    def accept(self, val):
        if self.at(val):
            self.next()
            return True
        return False

    def expect(self, val):
        if not self.accept(val):
            raise SyntaxError("期望 %r，实际 %r" % (val, self.peek().val))

    # --- 顶层
    def parse(self):
        q = {"match": [], "where": None, "return": None}
        seen = False
        while self.at("OPTIONAL") or self.at("MATCH"):
            self.accept("OPTIONAL")
            self.expect("MATCH")
            seen = True
            while True:
                q["match"].append(self.parse_pattern_part())
                if not self.accept(","):
                    break
            if self.accept("WHERE"):
                e = self.parse_expr()
                q["where"] = e if q["where"] is None else ("and", q["where"], e)
        if not seen:
            raise SyntaxError("查询必须以 MATCH 开头")
        if self.accept("RETURN"):
            q["return"] = self.parse_return()
        return q

    def parse_pattern_part(self):
        path_var, shortest = None, False
        if self.peek().kind == "ident" and self.peek(1).val == "=":
            path_var = self.next().val
            self.next()
        if self.at("shortestPath") or self.at("allShortestPaths"):
            shortest = True
            self.next()
            self.expect("(")
        node = self.parse_node()
        chain = [node]
        while self.at("-") or self.at("<"):
            rel = self.parse_rel()
            node = self.parse_node()
            chain.extend([rel, node])
        if shortest:
            self.expect(")")  # shortestPath((a)-[*..n]-(b)) 的收尾括号
        return {"path_var": path_var, "chain": chain, "shortest": shortest}

    def parse_node(self):
        self.expect("(")
        var, label, props = None, None, {}
        if self.peek().kind == "ident" and self.peek().val.upper() not in KEYWORDS:
            var = self.next().val
        if self.accept(":"):
            label = self.next().val
        if self.accept("{"):
            while not self.accept("}"):
                k = self.next().val
                self.expect(":")
                props[k] = self.parse_expr()
                self.accept(",")
        self.expect(")")
        return {"var": var, "label": label, "props": props}

    def parse_rel(self):
        direction = "both"
        if self.accept("<"):
            direction = "in"
            self.expect("-")
        else:
            self.expect("-")
        var, types, mn, mx = None, [], 1, 1
        if self.accept("["):
            if self.peek().kind == "ident" and self.peek().val.upper() not in KEYWORDS and self.peek(1).val in (":", "*", "]"):
                var = self.next().val
            if self.accept(":"):
                types.append(self.next().val)
                while self.accept("|"):
                    self.accept(":")
                    types.append(self.next().val)
            if self.accept("*"):
                mn, mx = 1, 8
                if self.peek().kind == "num":
                    mn = int(self.next().val)
                    mx = mn
                    if self.accept(".."):
                        mx = int(self.next().val) if self.peek().kind == "num" else 8
                elif self.accept(".."):
                    mx = int(self.next().val) if self.peek().kind == "num" else 8
            self.expect("]")
        if self.accept("->"):
            direction = "out"
        elif self.at("-"):
            self.next()
        return {"var": var, "types": types or None, "min": mn, "max": mx, "dir": direction}

    def parse_return(self):
        distinct = self.accept("DISTINCT")
        items = []
        while True:
            e = self.parse_expr()
            alias = None
            if self.accept("AS"):
                alias = self.next().val
            items.append({"expr": e, "alias": alias})
            if not self.accept(","):
                break
        order, skip, limit = [], 0, None
        if self.accept("ORDER"):
            self.expect("BY")
            while True:
                e = self.parse_expr()
                d = "ASC"
                if self.accept("DESC"):
                    d = "DESC"
                else:
                    self.accept("ASC")
                order.append({"expr": e, "dir": d})
                if not self.accept(","):
                    break
        if self.accept("SKIP"):
            skip = int(self.next().val)
        if self.accept("LIMIT"):
            limit = int(self.next().val)
        return {"distinct": distinct, "items": items, "order": order, "skip": skip, "limit": limit}

    # --- 表达式（优先级从低到高）
    def parse_expr(self):
        return self.parse_or()

    def parse_or(self):
        e = self.parse_and()
        while self.accept("OR"):
            e = ("or", e, self.parse_and())
        return e

    def parse_and(self):
        e = self.parse_not()
        while self.accept("AND"):
            e = ("and", e, self.parse_not())
        return e

    def parse_not(self):
        if self.accept("NOT"):
            return ("not", self.parse_not())
        return self.parse_cmp()

    def parse_cmp(self):
        e = self.parse_add()
        t = self.peek()
        if t.kind == "op" and t.val in ("=", "<>", "<", ">", "<=", ">="):
            op = self.next().val
            return ("cmp", op, e, self.parse_add())
        if self.at("IS"):
            self.next()
            neg = self.accept("NOT")
            self.expect("NULL")
            return ("isnull", e, neg)
        if self.at("CONTAINS"):
            self.next()
            return ("cmp", "CONTAINS", e, self.parse_add())
        if self.at("STARTS"):
            self.next()
            self.expect("WITH")
            return ("cmp", "STARTS WITH", e, self.parse_add())
        if self.at("ENDS"):
            self.next()
            self.expect("WITH")
            return ("cmp", "ENDS WITH", e, self.parse_add())
        if self.at("IN"):
            self.next()
            return ("cmp", "IN", e, self.parse_add())
        return e

    def parse_add(self):
        e = self.parse_mul()
        while self.peek().kind == "op" and self.peek().val in ("+", "-"):
            op = self.next().val
            e = ("arith", op, e, self.parse_mul())
        return e

    def parse_mul(self):
        e = self.parse_unary()
        while self.peek().kind == "op" and self.peek().val in ("*", "/"):
            op = self.next().val
            e = ("arith", op, e, self.parse_unary())
        return e

    def parse_unary(self):
        if self.peek().kind == "op" and self.peek().val == "-":
            self.next()
            return ("neg", self.parse_unary())
        return self.parse_atom()

    def parse_atom(self):
        t = self.peek()
        if t.kind == "num":
            self.next()
            return ("lit", t.val)
        if t.kind == "str":
            self.next()
            return ("lit", t.val)
        if t.kind == "param":
            self.next()
            return ("param", t.val)
        if t.kind == "punct" and t.val == "(":
            self.next()
            e = self.parse_expr()
            self.expect(")")
            return e
        if t.kind == "punct" and t.val == "[":
            self.next()
            items = []
            while not self.accept("]"):
                items.append(self.parse_expr())
                self.accept(",")
            return ("list", items)
        if t.kind == "ident":
            if t.val.upper() == "TRUE":
                self.next()
                return ("lit", True)
            if t.val.upper() == "FALSE":
                self.next()
                return ("lit", False)
            if t.val.upper() == "NULL":
                self.next()
                return ("lit", None)
            name = self.next().val
            if self.accept("("):
                distinct = self.accept("DISTINCT")
                args = []
                while not self.accept(")"):
                    if self.peek().kind == "op" and self.peek().val == "*":
                        self.next()
                        args.append(("lit", "*"))
                    else:
                        args.append(self.parse_expr())
                    self.accept(",")
                return ("func", name, args, distinct)
            if self.accept("."):
                prop = self.next().val
                return ("prop", name, prop)
            return ("var", name)
        raise SyntaxError("无法解析的记号 %r" % (t,))


# =====================================================================  执行
AGG_FUNCS = {"count", "collect", "avg", "max", "min", "sum"}


def _has_agg(e):
    if not isinstance(e, tuple):
        return False
    if e[0] == "func" and e[1].lower() in AGG_FUNCS:
        return True
    return any(_has_agg(x) for x in e[1:] if isinstance(x, (tuple, list))) or \
        any(_has_agg(x) for x in e if isinstance(x, list))


def _prop_of(store, nid, name):
    node = store.node(nid)
    if not node:
        return None
    return node.get(name)


class Executor:
    def __init__(self, store):
        self.s = store

    # ---------------------------------------------------------- 入口
    def run(self, query, params=None):
        params = params or {}
        ast = P(query).parse()
        bindings = self._match(ast["match"], params)
        if ast["where"] is not None:
            bindings = [b for b in bindings if self._truth(ast["where"], b, params)]
        if ast["return"] is None:
            return []
        return self._project(ast["return"], bindings, params)

    # ---------------------------------------------------------- MATCH
    def _match(self, parts, params):
        results = [{}]
        for part in parts:
            new = []
            for b in results:
                for nb, np_ in self._match_chain(part, b, params):
                    merged = dict(nb)
                    merged.update(np_)
                    new.append(merged)
            results = new
            if not results:
                break
        return results

    def _match_chain(self, part, binding, params):
        if part["shortest"]:
            return self._shortest(part, binding, params)
        chain = part["chain"]
        out = []

        def walk(i, b, path_nodes, path_rels):
            if i >= len(chain):
                np_ = {}
                if part["path_var"]:
                    np_[part["path_var"]] = {"nodes": list(path_nodes), "rels": list(path_rels),
                                             "len": len(path_rels)}
                out.append((dict(b), np_))
                return
            node = chain[i]
            if i == 0:
                for nid in self._candidates(node, b, params):
                    nb = self._bind(node, nid, b)
                    walk(2, nb, [nid], [])
                return
            rel = chain[i - 1]
            cur = path_nodes[-1]
            for relname, dst, rprops, via in self._expand(nid=cur, rel=rel, b=b, params=params):
                if not self._node_matches(node, dst, b, params):
                    continue
                nb = dict(b)
                if node.get("var"):
                    nb[node["var"]] = dst
                if rel.get("var"):
                    nb[rel["var"]] = {"rel": relname, "src": cur, "dst": dst, "props": rprops}
                walk(i + 2, nb, path_nodes + via, path_rels + [relname] * max(1, len(via)))

        walk(0, dict(binding), [], [])
        return out

    def _visited(self, path_nodes, dst, mn, mx):
        return mx == 1 and dst in path_nodes

    def _candidates(self, node, b, params):
        label = node["label"]
        if node.get("var") and node["var"] in b:
            return [b[node["var"]]]
        ids = list((self.s.v.get(label) or {}).keys()) if label else list(self.s.label_of.keys())
        for k, expr in (node.get("props") or {}).items():
            val = self._eval(expr, b, params)
            ids = [i for i in ids if self.s.node(i) and self._eq(self.s.node(i).get(k), val)]
        return ids

    def _bind(self, node, nid, b):
        nb = dict(b)
        if node.get("var"):
            nb[node["var"]] = nid
        return nb

    def _expand(self, nid, rel, b, params):
        """返回 [(relname, dst, props, [dst])]，变长关系返回沿途节点。"""
        types = rel["types"]
        mn, mx = rel["min"], rel["max"]
        results = []
        if mn == 1 and mx == 1:
            for relname, dst, props in self.s.neighbors(nid, types, rel["dir"]):
                results.append((relname, dst, props, [dst]))
            return results
        # BFS 枚举简单路径
        frontier = [(nid, [nid], [])]
        for depth in range(1, mx + 1):
            nxt = []
            for cur, nodes, rels in frontier:
                for relname, dst, props in self.s.neighbors(cur, types, rel["dir"]):
                    if dst in nodes:
                        continue
                    pn = nodes + [dst]
                    pr = rels + [relname]
                    if depth >= mn:
                        results.append((relname, dst, props, pn[1:]))
                    nxt.append((dst, pn, pr))
            frontier = nxt
            if not frontier:
                break
        return results

    def _shortest(self, part, binding, params):
        chain = part["chain"]
        start_ids = self._candidates(chain[0], binding, params)
        end_node = chain[2]
        rel = chain[1]
        out = []
        for sid in start_ids:
            # BFS
            from collections import deque
            q = deque([[sid]])
            seen = {sid: None}
            found = None
            while q:
                path = q.popleft()
                cur = path[-1]
                for relname, dst, props in self.s.neighbors(cur, rel["types"], rel["dir"]):
                    if dst in seen:
                        continue
                    seen[dst] = cur
                    np_ = path + [dst]
                    if self._node_matches(end_node, dst, binding, params):
                        found = np_
                        break
                    if len(np_) - 1 < rel["max"]:
                        q.append(np_)
                if found:
                    break
            if found:
                b = dict(binding)
                if chain[0].get("var"):
                    b[chain[0]["var"]] = found[0]
                if end_node.get("var"):
                    b[end_node["var"]] = found[-1]
                np_ = {}
                if part["path_var"]:
                    np_[part["path_var"]] = {"nodes": found, "rels": [], "len": len(found) - 1}
                out.append((b, np_))
        return out

    def _node_matches(self, node, nid, b, params):
        if node.get("var") and node["var"] in b:
            # 跨 MATCH 复用同一变量时，必须落在已绑定的节点上
            return b[node["var"]] == nid
        if node["label"] and self.s.label(nid) != node["label"]:
            return False
        for k, expr in (node.get("props") or {}).items():
            if not self._eq(self.s.node(nid).get(k), self._eval(expr, b, params)):
                return False
        return True

    # ---------------------------------------------------------- 求值
    def _eval(self, e, b, params):
        if not isinstance(e, tuple):
            return e
        k = e[0]
        if k == "lit":
            return e[1]
        if k == "param":
            return params.get(e[1])
        if k == "var":
            return b.get(e[1])
        if k == "prop":
            var, name = e[1], e[2]
            if var in b:
                val = b[var]
                if isinstance(val, dict) and "props" in val:
                    return val["props"].get(name)
                return _prop_of(self.s, val, name)
            return None
        if k == "neg":
            v = self._eval(e[1], b, params)
            return -v if isinstance(v, (int, float)) else v
        if k == "not":
            return not self._truth(e[1], b, params)
        if k == "and":
            return self._truth(e[1], b, params) and self._truth(e[2], b, params)
        if k == "or":
            return self._truth(e[1], b, params) or self._truth(e[2], b, params)
        if k == "isnull":
            v = self._eval(e[1], b, params)
            return (v is None) != e[2]
        if k == "cmp":
            op, l, r = e[1], self._eval(e[2], b, params), self._eval(e[3], b, params)
            return self._compare(op, l, r)
        if k == "arith":
            l, r = self._eval(e[2], b, params), self._eval(e[3], b, params)
            try:
                if e[1] == "+":
                    return l + r
                if e[1] == "-":
                    return l - r
                if e[1] == "*":
                    return l * r
                if e[1] == "/":
                    return l / r
            except TypeError:
                return None
        if k == "list":
            return [self._eval(x, b, params) for x in e[1]]
        if k == "func":
            return self._call(e[1].lower(), [self._eval(a, b, params) for a in e[2]], b)
        return None

    def _truth(self, e, b, params):
        v = self._eval(e, b, params)
        return bool(v)

    def _eq(self, a, b):
        if a is None or b is None:
            return a is b
        try:
            return float(a) == float(b) or str(a) == str(b)
        except (TypeError, ValueError):
            return str(a) == str(b)

    def _compare(self, op, l, r):
        if op == "IN":
            return l in (r or [])
        if op == "CONTAINS":
            return l is not None and r is not None and str(r) in str(l)
        if op == "STARTS WITH":
            return l is not None and r is not None and str(l).startswith(str(r))
        if op == "ENDS WITH":
            return l is not None and r is not None and str(l).endswith(str(r))
        if l is None or r is None:
            return False
        try:
            l, r = (float(l), float(r))
        except (TypeError, ValueError):
            l, r = str(l), str(r)
        return {"=": l == r, "<>": l != r, "<": l < r, ">": l > r,
                "<=": l <= r, ">=": l >= r}[op]

    def _call(self, name, args, b):
        if name == "labels":
            nid = args[0]
            return [self.s.label(nid)] if nid else []
        if name == "length":
            a = args[0]
            if isinstance(a, dict):
                return a.get("len", len(a.get("nodes", [])) - 1)
            return len(a or [])
        if name == "nodes":
            return [self.s.node(x) for x in (args[0] or {}).get("nodes", [])]
        if name == "relationships":
            return (args[0] or {}).get("rels", [])
        if name == "substring":
            s = str(args[0] or "")
            st = int(args[1] or 0)
            return s[st:st + int(args[2])] if len(args) > 2 and args[2] is not None else s[st:]
        if name == "tolower":
            return str(args[0]).lower() if args[0] is not None else None
        if name == "toupper":
            return str(args[0]).upper() if args[0] is not None else None
        if name == "tointeger":
            try:
                return int(float(args[0]))
            except (TypeError, ValueError):
                return None
        if name == "tostring":
            return None if args[0] is None else str(args[0])
        if name == "round":
            return round(float(args[0]), int(args[1]) if len(args) > 1 else 0)
        if name == "coalesce":
            for a in args:
                if a is not None:
                    return a
            return None
        if name == "size":
            return len(args[0] or [])
        return None

    # ---------------------------------------------------------- 投影
    def _project(self, ret, bindings, params):
        ctxs = [dict(b) for b in bindings]
        # 判断是否聚合查询
        agg = any(_has_agg(it["expr"]) for it in ret["items"])
        aliases = [it["alias"] or self._label(it["expr"]) for it in ret["items"]]
        if not agg:
            rows = []
            for b in ctxs:
                rows.append({a: self._eval(it["expr"], b, params) for a, it in zip(aliases, ret["items"])})
            if ret["distinct"]:
                seen, uniq = set(), []
                for r in rows:
                    k = tuple(sorted((kk, str(vv)) for kk, vv in r.items()))
                    if k not in seen:
                        seen.add(k)
                        uniq.append(r)
                rows = uniq
            rows = self._order(rows, ret["order"], aliases)
            sk, lm = ret["skip"] or 0, ret["limit"]
            return rows[sk: sk + lm] if lm is not None else rows[sk:]

        # 聚合：按非聚合项分组
        group_idx = [i for i, it in enumerate(ret["items"]) if not _has_agg(it["expr"])]
        groups = {}
        for b in ctxs:
            key = tuple(str(self._eval(ret["items"][i]["expr"], b, params)) for i in group_idx)
            groups.setdefault(key, []).append(b)
        rows = []
        for key, bs in groups.items():
            row = {}
            for i, it in enumerate(ret["items"]):
                if i in group_idx:
                    row[aliases[i]] = self._eval(it["expr"], bs[0], params)
                else:
                    row[aliases[i]] = self._agg(it["expr"], bs, params)
            rows.append(row)
        rows = self._order(rows, ret["order"], aliases)
        sk, lm = ret["skip"] or 0, ret["limit"]
        return rows[sk: sk + lm] if lm is not None else rows[sk:]

    def _agg(self, expr, bindings, params):
        assert expr[0] == "func"
        name, arg, distinct = expr[1].lower(), expr[2][0], expr[3]
        vals = [self._eval(arg, b, params) for b in bindings]
        if distinct:
            seen, uniq = set(), []
            for v in vals:
                k = str(v)
                if k not in seen:
                    seen.add(k)
                    uniq.append(v)
            vals = uniq
        if name == "count":
            if arg == ("lit", "*"):
                return len(bindings)
            return sum(1 for v in vals if v is not None)
        if name == "collect":
            return [v for v in vals if v is not None]
        nums = []
        for v in vals:
            try:
                nums.append(float(v))
            except (TypeError, ValueError):
                pass
        if name == "avg":
            return round(sum(nums) / len(nums), 2) if nums else 0
        if name == "sum":
            return sum(nums)
        if name == "max":
            return max([v for v in vals if v is not None], default=None)
        if name == "min":
            return min([v for v in vals if v is not None], default=None)
        return None

    def _order(self, rows, order, aliases):
        if not order:
            return rows

        def key_of(r, o):
            e = o["expr"]
            if e[0] == "var" and e[1] in r:
                v = r[e[1]]
            elif e[0] == "prop" and e[1] in r:
                v = r[e[1]]
            else:
                v = r.get(self._label(e))
            return v

        for o in reversed(order):
            rows = sorted(rows, key=lambda r: (key_of(r, o) is None, str(key_of(r, o)).lower()
                                               if isinstance(key_of(r, o), str)
                                               else key_of(r, o)),
                          reverse=(o["dir"] == "DESC"))
        return rows

    def _label(self, e):
        if e[0] == "prop":
            return "%s_%s" % (e[1], e[2])
        if e[0] == "func":
            return "%s_%s" % (e[1], self._label(e[2][0]) if e[2] else "")
        if e[0] == "var":
            return e[1]
        if e[0] == "param":
            return e[1]
        return str(e)