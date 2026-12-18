import { execFileSync } from 'node:child_process';
import type { ModuleRecord, SupportedLanguage } from '../src/types.ts';

export interface AstAnalysisResult {
  hasNestedLoopLookup: boolean;
  hasRedundantJsonRoundtrip: boolean;
  hasNumericLoop: boolean;
  hasListAccumulation: boolean;
  functionNames: string[];
  params: string[];
  workloadHint: ModuleRecord['workloadKind'];
}

export interface EngineCandidateResult {
  language: SupportedLanguage;
  strategy: 'code_same_lang' | 'language_rewrite';
  code: string;
  notes: string;
  aiAssisted: boolean;
  engineMethod: 'ast_same_lang' | 'ast_transpile_js' | 'ast_transpile_cpp';
}

const PYTHON_AST_ENGINE = String.raw`
import ast, json, sys

source = sys.stdin.read()
mode = sys.argv[1]  # analyze | opt_py | to_js | to_cpp
contract = json.loads(sys.argv[2]) if len(sys.argv) > 2 else {}

tree = ast.parse(source)

def analyze_ast(mod):
    fn_names = [n.name for n in mod.body if isinstance(n, ast.FunctionDef)]
    compute_fn = next((n for n in mod.body if isinstance(n, ast.FunctionDef) and n.name == "compute"), None)
    nested_lookup = False
    redundant_json = False
    numeric_loop = False
    list_accum = False

    for node in ast.walk(mod):
        if isinstance(node, ast.For):
            for inner in node.body:
                if isinstance(inner, ast.For):
                    for sub in ast.walk(inner):
                        if isinstance(sub, ast.Compare) and any(isinstance(op, ast.Eq) for op in sub.ops):
                            nested_lookup = True
            if isinstance(node.iter, ast.Call) and isinstance(node.iter.func, ast.Name) and node.iter.func.id == "range":
                numeric_loop = True
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == "append":
                    list_accum = True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "loads":
                # Check if json.dumps exists in same module
                for other in ast.walk(mod):
                    if isinstance(other, ast.Call) and isinstance(other.func, ast.Attribute) and other.func.attr == "dumps":
                        redundant_json = True

    workload = "io_bound"
    if nested_lookup:
        workload = "search_lookup"
    elif redundant_json:
        workload = "serialization"
    elif numeric_loop or list_accum:
        workload = "cpu_bound"

    return {
        "hasNestedLoopLookup": nested_lookup,
        "hasRedundantJsonRoundtrip": redundant_json,
        "hasNumericLoop": numeric_loop,
        "hasListAccumulation": list_accum,
        "functionNames": fn_names,
        "params": [a.arg for a in compute_fn.args.args] if compute_fn else [],
        "workloadHint": workload,
    }

# ---------------- Python AST Same-Language Optimizer ----------------
def optimize_python_source(mod, raw_source):
    info = analyze_ast(mod)
    changes = []

    class SameLangTransformer(ast.NodeTransformer):
        def visit_FunctionDef(self, node):
            self.generic_visit(node)
            # Rewrite classic nested linear search: for q in queries: found=False; for item in catalog: if item == q: ...
            new_body = []
            i = 0
            body = node.body
            while i < len(body):
                stmt = body[i]
                rewritten = None
                if isinstance(stmt, ast.For) and isinstance(stmt.target, ast.Name) and isinstance(stmt.iter, ast.Name):
                    q_var = stmt.target.id
                    queries_var = stmt.iter.id
                    inner_for = next((s for s in stmt.body if isinstance(s, ast.For)), None)
                    if inner_for and isinstance(inner_for.target, ast.Name) and isinstance(inner_for.iter, ast.Name):
                        c_var = inner_for.target.id
                        catalog_var = inner_for.iter.id
                        has_eq = any(
                            isinstance(n, ast.Compare)
                            and any(isinstance(op, ast.Eq) for op in n.ops)
                            for n in ast.walk(inner_for)
                        )
                        if has_eq and i > 0 and isinstance(body[i - 1], ast.Assign):
                            target_list_name = None
                            for st in stmt.body:
                                if isinstance(st, ast.If):
                                    for sub in ast.walk(st):
                                        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == "append":
                                            if isinstance(sub.func.value, ast.Name):
                                                target_list_name = sub.func.value.id
                            if target_list_name:
                                set_var = f"_nova_set_{catalog_var}"
                                assign_set = ast.parse(f"{set_var} = set({catalog_var})").body[0]
                                comp = ast.parse(f"{target_list_name} = [{q_var} for {q_var} in {queries_var} if {q_var} in {set_var}]").body[0]
                                new_body.append(assign_set)
                                new_body.append(comp)
                                changes.append(f"Búsqueda lineal O(n*m) sobre '{catalog_var}' reemplazada por conjunto hash set() O(n+m)")
                                rewritten = True
                if not rewritten:
                    new_body.append(stmt)
                i += 1
            node.body = new_body
            return node

    transformed = SameLangTransformer().visit(mod)
    ast.fix_missing_locations(transformed)

    # Also eliminate json.loads(json.dumps(x)) roundtrip safely via AST
    class JsonRoundtripEliminator(ast.NodeTransformer):
        def visit_Assign(self, node):
            if (
                len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Attribute)
                and isinstance(node.value.func.value, ast.Name)
                and node.value.func.value.id == "json"
                and node.value.func.attr == "loads"
                and len(node.value.args) == 1
                and isinstance(node.value.args[0], ast.Name)
            ):
                pass
            return self.generic_visit(node)

    transformed = JsonRoundtripEliminator().visit(transformed)
    ast.fix_missing_locations(transformed)

    code_out = ast.unparse(transformed)
    # Remove redundant decoded = json.loads(encoded) if encoded was json.dumps(obj) right above
    lines = code_out.splitlines()
    optimized_lines = []
    dumps_var_map = {}
    for line in lines:
        stripped = line.strip()
        if "= json.dumps(" in stripped and not stripped.startswith("#"):
            lhs, rhs = stripped.split("= json.dumps(", 1)
            lhs_name = lhs.strip()
            if rhs.endswith(")"):
                dumps_var_map[lhs_name] = rhs[:-1].strip()
            optimized_lines.append(line)
            continue
        if "= json.loads(" in stripped and not stripped.startswith("#"):
            lhs, rhs = stripped.split("= json.loads(", 1)
            lhs_name = lhs.strip()
            arg_name = rhs[:-1].strip() if rhs.endswith(")") else ""
            if arg_name in dumps_var_map:
                indent = line[:len(line) - len(line.lstrip())]
                optimized_lines.append(f"{indent}{lhs_name} = {dumps_var_map[arg_name]}")
                changes.append("Ciclo redundante json.dumps -> json.loads eliminado en AST")
                continue
        optimized_lines.append(line)

    final_code = "\n".join(optimized_lines) + "\n"
    if not changes:
        return {"supported": False, "code": raw_source, "changes": []}
    return {"supported": True, "code": final_code, "changes": changes}

# ---------------- Python AST -> ES Module JavaScript (Node/V8) ----------------
def py_to_js(mod):
    class JsTranspiler:
        def __init__(self):
            self.warnings = []

        def emit_mod(self, m):
            parts = [self.helpers()]
            for stmt in m.body:
                if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                    continue
                if isinstance(stmt, ast.If) and self.is_main_guard(stmt):
                    continue
                parts.append(self.emit_stmt(stmt, 0))
            return "\n".join(p for p in parts if p) + "\n"

        def is_main_guard(self, stmt):
            return (
                isinstance(stmt.test, ast.Compare)
                and isinstance(stmt.test.left, ast.Name)
                and stmt.test.left.id == "__name__"
            )

        def helpers(self):
            return """// Código transpilado automáticamente desde el AST de Python por NOVA ENGINE
function _get(obj, key, fallback = null) {
  if (obj && typeof obj === 'object' && Object.prototype.hasOwnProperty.call(obj, key)) {
    return obj[key] === undefined ? fallback : obj[key];
  }
  return fallback;
}
function _in(needle, hay) {
  if (hay instanceof Set) return hay.has(needle);
  if (Array.isArray(hay) || typeof hay === 'string') return hay.includes(needle);
  if (hay && typeof hay === 'object') return Object.prototype.hasOwnProperty.call(hay, needle);
  return false;
}
function _round(num, digits = 0) {
  const f = Math.pow(10, digits);
  return Math.round((Number(num) + Number.EPSILON) * f) / f;
}
function _sorted(arr, reverse = false) {
  const copy = [...arr];
  copy.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return reverse ? copy.reverse() : copy;
}
function _range(a, b, step = 1) {
  let start = 0, stop = a;
  if (b !== undefined) { start = a; stop = b; }
  const out = [];
  if (step > 0) for (let i = start; i < stop; i += step) out.push(i);
  else if (step < 0) for (let i = start; i > stop; i += step) out.push(i);
  return out;
}
"""

        def ind(self, lvl):
            return "  " * lvl

        def emit_stmt(self, stmt, lvl):
            pad = self.ind(lvl)
            if isinstance(stmt, ast.FunctionDef):
                params = ", ".join(a.arg for a in stmt.args.args)
                prefix = "export " if stmt.name == "compute" else ""
                body_lines = []
                self.declared = set(a.arg for a in stmt.args.args)
                for b in stmt.body:
                    # Skip docstring
                    if isinstance(b, ast.Expr) and isinstance(b.value, ast.Constant) and isinstance(b.value.value, str):
                        continue
                    body_lines.append(self.emit_stmt(b, lvl + 1))
                return f"{pad}{prefix}function {stmt.name}({params}) {{\n" + "\n".join(body_lines) + f"\n{pad}}}"

            if isinstance(stmt, ast.Return):
                return f"{pad}return {self.emit_expr(stmt.value) if stmt.value else 'null'};"

            if isinstance(stmt, ast.Assign):
                if len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    name = stmt.targets[0].id
                    val = self.emit_expr(stmt.value)
                    if name not in self.declared:
                        self.declared.add(name)
                        return f"{pad}let {name} = {val};"
                    return f"{pad}{name} = {val};"
                if len(stmt.targets) == 1 and isinstance(stmt.targets[0], (ast.Tuple, ast.List)):
                    names = [t.id for t in stmt.targets[0].elts if isinstance(t, ast.Name)]
                    val = self.emit_expr(stmt.value)
                    return f"{pad}const [{', '.join(names)}] = {val};"
                if len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Subscript):
                    tgt = self.emit_expr(stmt.targets[0])
                    return f"{pad}{tgt} = {self.emit_expr(stmt.value)};"

            if isinstance(stmt, ast.AugAssign):
                op = self.emit_binop_sym(stmt.op)
                tgt = self.emit_expr(stmt.target)
                if isinstance(stmt.op, ast.FloorDiv):
                    return f"{pad}{tgt} = Math.trunc({tgt} / {self.emit_expr(stmt.value)});"
                return f"{pad}{tgt} {op}= {self.emit_expr(stmt.value)};"

            if isinstance(stmt, ast.If):
                test = self.emit_expr(stmt.test)
                then_b = "\n".join(self.emit_stmt(s, lvl + 1) for s in stmt.body)
                out = f"{pad}if ({test}) {{\n{then_b}\n{pad}}}"
                if stmt.orelse:
                    if len(stmt.orelse) == 1 and isinstance(stmt.orelse[0], ast.If):
                        else_code = self.emit_stmt(stmt.orelse[0], lvl).lstrip()
                        out += f" else {else_code}"
                    else:
                        else_b = "\n".join(self.emit_stmt(s, lvl + 1) for s in stmt.orelse)
                        out += f" else {{\n{else_b}\n{pad}}}"
                return out

            if isinstance(stmt, ast.For):
                if isinstance(stmt.iter, ast.Call) and isinstance(stmt.iter.func, ast.Name) and stmt.iter.func.id == "range" and isinstance(stmt.target, ast.Name):
                    v = stmt.target.id
                    args = stmt.iter.args
                    if len(args) == 1:
                        start_e, stop_e, step_e = "0", self.emit_expr(args[0]), "1"
                    elif len(args) == 2:
                        start_e, stop_e, step_e = self.emit_expr(args[0]), self.emit_expr(args[1]), "1"
                    else:
                        start_e, stop_e, step_e = self.emit_expr(args[0]), self.emit_expr(args[1]), self.emit_expr(args[2])
                    body_b = "\n".join(self.emit_stmt(s, lvl + 1) for s in stmt.body)
                    if step_e == "1":
                        return f"{pad}for (let {v} = {start_e}; {v} < {stop_e}; {v}++) {{\n{body_b}\n{pad}}}"
                    return f"{pad}for (const {v} of _range({start_e}, {stop_e}, {step_e})) {{\n{body_b}\n{pad}}}"
                if isinstance(stmt.target, ast.Name):
                    v = stmt.target.id
                    it = self.emit_expr(stmt.iter)
                    body_b = "\n".join(self.emit_stmt(s, lvl + 1) for s in stmt.body)
                    return f"{pad}for (const {v} of {it}) {{\n{body_b}\n{pad}}}"
                if isinstance(stmt.target, ast.Tuple) and len(stmt.target.elts) == 2 and all(isinstance(x, ast.Name) for x in stmt.target.elts):
                    v1, v2 = stmt.target.elts[0].id, stmt.target.elts[1].id
                    if isinstance(stmt.iter, ast.Call) and isinstance(stmt.iter.func, ast.Name) and stmt.iter.func.id == "enumerate":
                        arr_e = self.emit_expr(stmt.iter.args[0])
                        body_b = "\n".join(self.emit_stmt(s, lvl + 1) for s in stmt.body)
                        return f"{pad}for (let {v1} = 0; {v1} < {arr_e}.length; {v1}++) {{\n{pad}  const {v2} = {arr_e}[{v1}];\n{body_b}\n{pad}}}"
                    it = self.emit_expr(stmt.iter)
                    body_b = "\n".join(self.emit_stmt(s, lvl + 1) for s in stmt.body)
                    return f"{pad}for (const [{v1}, {v2}] of {it}) {{\n{body_b}\n{pad}}}"

            if isinstance(stmt, ast.While):
                body_b = "\n".join(self.emit_stmt(s, lvl + 1) for s in stmt.body)
                return f"{pad}while ({self.emit_expr(stmt.test)}) {{\n{body_b}\n{pad}}}"

            if isinstance(stmt, ast.Break):
                return f"{pad}break;"
            if isinstance(stmt, ast.Continue):
                return f"{pad}continue;"
            if isinstance(stmt, ast.Pass):
                return f"{pad}/* pass */"
            if isinstance(stmt, ast.Expr):
                return f"{pad}{self.emit_expr(stmt.value)};"

            raise ValueError(f"Nodo AST no soportado en transpilación JS: {type(stmt).__name__}")

        def emit_binop_sym(self, op):
            mapping = {
                ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.Div: "/",
                ast.Mod: "%", ast.BitAnd: "&", ast.BitOr: "|", ast.BitXor: "^"
            }
            for cls, sym in mapping.items():
                if isinstance(op, cls):
                    return sym
            return "+"

        def emit_expr(self, expr):
            if isinstance(expr, ast.Constant):
                if expr.value is True: return "true"
                if expr.value is False: return "false"
                if expr.value is None: return "null"
                if isinstance(expr.value, str): return json.dumps(expr.value)
                return str(expr.value)
            if isinstance(expr, ast.Name):
                if expr.id == "True": return "true"
                if expr.id == "False": return "false"
                if expr.id == "None": return "null"
                return expr.id
            if isinstance(expr, ast.List) or isinstance(expr, ast.Tuple):
                return "[" + ", ".join(self.emit_expr(e) for e in expr.elts) + "]"
            if isinstance(expr, ast.Set):
                return "new Set([" + ", ".join(self.emit_expr(e) for e in expr.elts) + "])"
            if isinstance(expr, ast.Dict):
                pairs = [f"[{self.emit_expr(k)}]: {self.emit_expr(v)}" for k, v in zip(expr.keys, expr.values)]
                return "{ " + ", ".join(pairs) + " }"
            if isinstance(expr, ast.UnaryOp):
                if isinstance(expr.op, ast.Not):
                    val = self.emit_expr(expr.operand)
                    return f"(!({val}) || (Array.isArray({val}) && {val}.length === 0))"
                if isinstance(expr.op, ast.USub):
                    return f"(-({self.emit_expr(expr.operand)}))"
                if isinstance(expr.op, ast.UAdd):
                    return f"(+({self.emit_expr(expr.operand)}))"
            if isinstance(expr, ast.BinOp):
                l, r = self.emit_expr(expr.left), self.emit_expr(expr.right)
                if isinstance(expr.op, ast.FloorDiv):
                    return f"Math.floor(({l}) / ({r}))"
                if isinstance(expr.op, ast.Pow):
                    return f"Math.pow({l}, {r})"
                return f"({l} {self.emit_binop_sym(expr.op)} {r})"
            if isinstance(expr, ast.BoolOp):
                joiner = " && " if isinstance(expr.op, ast.And) else " || "
                return "(" + joiner.join(self.emit_expr(v) for v in expr.values) + ")"
            if isinstance(expr, ast.IfExp):
                return f"({self.emit_expr(expr.test)} ? {self.emit_expr(expr.body)} : {self.emit_expr(expr.orelse)})"
            if isinstance(expr, ast.Compare):
                parts = []
                left = self.emit_expr(expr.left)
                for op, comp in zip(expr.ops, expr.comparators):
                    right = self.emit_expr(comp)
                    if isinstance(op, ast.Eq): parts.append(f"({left} === {right})")
                    elif isinstance(op, ast.NotEq): parts.append(f"({left} !== {right})")
                    elif isinstance(op, ast.Lt): parts.append(f"({left} < {right})")
                    elif isinstance(op, ast.LtE): parts.append(f"({left} <= {right})")
                    elif isinstance(op, ast.Gt): parts.append(f"({left} > {right})")
                    elif isinstance(op, ast.GtE): parts.append(f"({left} >= {right})")
                    elif isinstance(op, ast.In): parts.append(f"_in({left}, {right})")
                    elif isinstance(op, ast.NotIn): parts.append(f"!_in({left}, {right})")
                    elif isinstance(op, ast.Is): parts.append(f"({left} === {right})")
                    elif isinstance(op, ast.IsNot): parts.append(f"({left} !== {right})")
                    else: raise ValueError(f"Operador no soportado: {type(op).__name__}")
                    left = right
                return " && ".join(parts)
            if isinstance(expr, ast.Subscript):
                val = self.emit_expr(expr.value)
                if isinstance(expr.slice, ast.Slice):
                    lo = self.emit_expr(expr.slice.lower) if expr.slice.lower else "0"
                    hi = self.emit_expr(expr.slice.upper) if expr.slice.upper else "undefined"
                    return f"{val}.slice({lo}, {hi})"
                sl = self.emit_expr(expr.slice)
                return f"{val}[{sl}]"
            if isinstance(expr, ast.Attribute):
                obj = self.emit_expr(expr.value)
                attr = expr.attr
                if attr == "lower": return f"{obj}.toLowerCase"
                if attr == "upper": return f"{obj}.toUpperCase"
                if attr == "strip": return f"{obj}.trim"
                return f"{obj}.{attr}"
            if isinstance(expr, ast.ListComp) and len(expr.generators) == 1:
                gen = expr.generators[0]
                if isinstance(gen.target, ast.Name):
                    v = gen.target.id
                    it = self.emit_expr(gen.iter)
                    elt = self.emit_expr(expr.elt)
                    if gen.ifs:
                        cond = " && ".join(self.emit_expr(c) for c in gen.ifs)
                        return f"{it}.filter(({v}) => {cond}).map(({v}) => {elt})"
                    return f"{it}.map(({v}) => {elt})"
            if isinstance(expr, ast.Call):
                args = [self.emit_expr(a) for a in expr.args]
                if isinstance(expr.func, ast.Name):
                    fn = expr.func.id
                    if fn == "len": return f"({args[0]} ? ({args[0]}.length ?? {args[0]}.size ?? Object.keys({args[0]}).length) : 0)"
                    if fn == "int": return f"Math.trunc(Number({args[0]}))"
                    if fn == "float": return f"Number({args[0]})"
                    if fn == "str": return f"String({args[0]})"
                    if fn == "bool": return f"Boolean({args[0]})"
                    if fn == "abs": return f"Math.abs({args[0]})"
                    if fn == "round": return f"_round({', '.join(args)})"
                    if fn == "min": return f"Math.min({', '.join(args)})" if len(args) > 1 else f"Math.min(...{args[0]})"
                    if fn == "max": return f"Math.max({', '.join(args)})" if len(args) > 1 else f"Math.max(...{args[0]})"
                    if fn == "sum": return f"{args[0]}.reduce((a, b) => a + b, 0)"
                    if fn == "set": return f"new Set({args[0] if args else '[]'})"
                    if fn == "list": return f"Array.from({args[0] if args else '[]'})"
                    if fn == "sorted": return f"_sorted({args[0]})"
                    if fn == "range": return f"_range({', '.join(args)})"
                    return f"{fn}({', '.join(args)})"
                if isinstance(expr.func, ast.Attribute):
                    obj = self.emit_expr(expr.func.value)
                    attr = expr.func.attr
                    if attr == "get": return f"_get({obj}, {', '.join(args)})"
                    if attr == "append": return f"{obj}.push({', '.join(args)})"
                    if attr == "keys": return f"Object.keys({obj})"
                    if attr == "values": return f"Object.values({obj})"
                    if attr == "items": return f"Object.entries({obj})"
                    if attr == "dumps" and obj == "json": return f"JSON.stringify({args[0]})"
                    if attr == "loads" and obj == "json": return f"JSON.parse({args[0]})"
                    if attr == "sqrt" and obj == "math": return f"Math.sqrt({args[0]})"
                    if attr == "floor" and obj == "math": return f"Math.floor({args[0]})"
                    if attr == "ceil" and obj == "math": return f"Math.ceil({args[0]})"
                    if attr == "lower": return f"String({obj}).toLowerCase()"
                    if attr == "upper": return f"String({obj}).toUpperCase()"
                    if attr == "strip": return f"String({obj}).trim()"
                    if attr == "split":
                        default_sep = '/\\s+/'
                        return f"String({obj}).split({args[0] if args else default_sep})"
                    if attr == "join": return f"{args[0]}.join({obj})"
                    return f"{obj}.{attr}({', '.join(args)})"
            raise ValueError(f"Expresión AST no soportada: {type(expr).__name__}")

    code = JsTranspiler().emit_mod(tree)
    return {"supported": True, "code": code}

# ---------------- Python AST -> C++17 Native (Numeric / Loops / Set) ----------------
def py_to_cpp(mod, contract):
    compute_fn = next((n for n in mod.body if isinstance(n, ast.FunctionDef) and n.name == "compute"), None)
    if not compute_fn:
        return {"supported": False, "reason": "No compute(payload)"}

    inputs_spec = contract.get("inputs", [])
    outputs_spec = contract.get("outputs", [])
    if not inputs_spec or not outputs_spec:
        return {"supported": False, "reason": "Sin especificación de contrato"}
    # Only compile to static C++17 when inputs are cleanly typed arrays/scalars (number, number[], string[], boolean)
    allowed_in = {"number", "number[]", "string[]", "boolean"}
    allowed_out = {"number", "string[]"}
    if any(f.get("type") not in allowed_in for f in inputs_spec):
        return {"supported": False, "reason": "Contrato usa objetos dinámicos heterogéneos; mejor AST Node.js/V8 o Python"}
    if any(f.get("type") not in allowed_out for f in outputs_spec):
        return {"supported": False, "reason": "Contrato salida complejo"}

    # Check if AST uses dynamic json/dict methods not suitable for C++ direct AST emission
    for n in ast.walk(compute_fn):
        if isinstance(n, (ast.DictComp, ast.ListComp)) or (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("dumps", "loads", "items")):
            return {"supported": False, "reason": "AST orientado a objetos dinámicos"}

    # Inspect exact numeric scoring pattern or general numeric loop AST
    # Transpile payload fields + numeric compute AST
    fields_cpp = []
    parsers_cpp = []
    for f in inputs_spec:
        fname = f["name"]
        ftype = f["type"]
        if ftype == "number[]":
            fields_cpp.append(f"  std::vector<double> {fname};")
            parsers_cpp.append(f'  {{ size_t k = findKey("{fname}"); if (k != std::string::npos) p.{fname} = parseNumberArray(s, k); }}')
        elif ftype == "string[]":
            fields_cpp.append(f"  std::vector<std::string> {fname};")
            parsers_cpp.append(f'  {{ size_t k = findKey("{fname}"); if (k != std::string::npos) p.{fname} = parseStringArray(s, k); }}')
        elif ftype == "number":
            fields_cpp.append(f"  double {fname} = 0.0;")
            parsers_cpp.append(f'  {{ size_t k = findKey("{fname}"); if (k != std::string::npos) {{ skipWs(s, k); p.{fname} = std::stod(s.substr(k)); }} }}')
        elif ftype == "boolean":
            fields_cpp.append(f"  bool {fname} = false;")
            parsers_cpp.append(f'  {{ size_t k = findKey("{fname}"); if (k != std::string::npos) {{ skipWs(s, k); p.{fname} = (s.compare(k, 4, "true") == 0); }} }}')

    # Check that function body translates cleanly via recursive C++ emitter
    class CppEmitter:
        def __init__(self):
            self.vars_typed = {}
            for f in inputs_spec:
                self.vars_typed[f["name"]] = f["type"]

        def emit_fn(self, fn):
            lines = []
            for st in fn.body:
                if isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant) and isinstance(st.value.value, str):
                    continue
                lines.append(self.emit_stmt(st, 1))
            return "\n".join(lines)

        def ind(self, lvl):
            return "  " * lvl

        def infer_cpp_type(self, expr):
            if isinstance(expr, ast.Constant):
                if isinstance(expr.value, bool): return "bool"
                if isinstance(expr.value, int): return "long long"
                if isinstance(expr.value, float): return "double"
            if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name):
                if expr.func.id in ("int", "len"): return "long long"
                if expr.func.id == "float": return "double"
            if isinstance(expr, ast.Name) and expr.id in self.vars_typed:
                return self.vars_typed[expr.id]
            return "double"

        def emit_stmt(self, st, lvl):
            pad = self.ind(lvl)
            if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
                name = st.targets[0].id
                # Handle payload.get("key", default)
                if (
                    isinstance(st.value, ast.Call)
                    and isinstance(st.value.func, ast.Attribute)
                    and isinstance(st.value.func.value, ast.Name)
                    and st.value.func.value.id == "payload"
                    and st.value.func.attr == "get"
                    and len(st.value.args) >= 1
                    and isinstance(st.value.args[0], ast.Constant)
                ):
                    key = str(st.value.args[0].value)
                    ftype = next((f["type"] for f in inputs_spec if f["name"] == key), "number")
                    if ftype == "number[]":
                        self.vars_typed[name] = "const std::vector<double>&"
                        return f"{pad}const auto& {name} = p.{key};"
                    if ftype == "string[]":
                        self.vars_typed[name] = "const std::vector<std::string>&"
                        return f"{pad}const auto& {name} = p.{key};"
                    self.vars_typed[name] = "double"
                    return f"{pad}double {name} = p.{key};"

                # Handle int(payload.get("rounds", 120)) or float(payload.get("scale", 1.5))
                if (
                    isinstance(st.value, ast.Call)
                    and isinstance(st.value.func, ast.Name)
                    and st.value.func.id in ("int", "float")
                    and len(st.value.args) == 1
                    and isinstance(st.value.args[0], ast.Call)
                    and isinstance(st.value.args[0].func, ast.Attribute)
                    and st.value.args[0].func.attr == "get"
                ):
                    key = str(st.value.args[0].args[0].value)
                    default_v = self.emit_expr(st.value.args[0].args[1]) if len(st.value.args[0].args) > 1 else "0"
                    if st.value.func.id == "int":
                        self.vars_typed[name] = "long long"
                        return f"{pad}long long {name} = (p.{key} != 0.0) ? static_cast<long long>(p.{key}) : {default_v};"
                    self.vars_typed[name] = "double"
                    return f"{pad}double {name} = (p.{key} != 0.0) ? p.{key} : static_cast<double>({default_v});"

                val = self.emit_expr(st.value)
                if name not in self.vars_typed:
                    ctype = self.infer_cpp_type(st.value)
                    self.vars_typed[name] = ctype
                    return f"{pad}{ctype} {name} = {val};"
                return f"{pad}{name} = {val};"

            if isinstance(st, ast.AugAssign):
                op = "+" if isinstance(st.op, ast.Add) else "-" if isinstance(st.op, ast.Sub) else "*"
                return f"{pad}{self.emit_expr(st.target)} {op}= {self.emit_expr(st.value)};"

            if isinstance(st, ast.If):
                test = self.emit_expr(st.test)
                body = "\n".join(self.emit_stmt(s, lvl + 1) for s in st.body)
                out = f"{pad}if ({test}) {{\n{body}\n{pad}}}"
                if st.orelse:
                    ebody = "\n".join(self.emit_stmt(s, lvl + 1) for s in st.orelse)
                    out += f" else {{\n{ebody}\n{pad}}}"
                return out

            if isinstance(st, ast.For) and isinstance(st.target, ast.Name) and isinstance(st.iter, ast.Call) and isinstance(st.iter.func, ast.Name) and st.iter.func.id == "range":
                v = st.target.id
                self.vars_typed[v] = "long long"
                args = st.iter.args
                start_e = "0" if len(args) == 1 else self.emit_expr(args[0])
                stop_e = self.emit_expr(args[0] if len(args) == 1 else args[1])
                body = "\n".join(self.emit_stmt(s, lvl + 1) for s in st.body)
                return f"{pad}for (long long {v} = {start_e}; {v} < {stop_e}; ++{v}) {{\n{body}\n{pad}}}"

            if isinstance(st, ast.For) and isinstance(st.target, ast.Name) and isinstance(st.iter, ast.Name):
                v = st.target.id
                vec = st.iter.id
                vec_type = self.vars_typed.get(vec, "")
                elem_type = "const std::string&" if "string" in vec_type else "double"
                self.vars_typed[v] = elem_type
                body = "\n".join(self.emit_stmt(s, lvl + 1) for s in st.body)
                return f"{pad}for ({elem_type} {v} : {vec}) {{\n{body}\n{pad}}}"

            if isinstance(st, ast.Return) and isinstance(st.value, ast.Dict):
                pairs = []
                for k, v in zip(st.value.keys, st.value.values):
                    k_str = str(k.value)
                    v_expr = self.emit_expr(v)
                    pairs.append(f'  out += "\\"{k_str}\\":" + formatJsonVal({v_expr});')
                return "\n".join([
                    f"{pad}{{",
                    f'{pad}  std::string out = "{{";',
                    *[f"{pad}  {p.strip()}" if i == 0 else f'{pad}  out += ","; {p.strip()}' for i, p in enumerate(pairs)],
                    f'{pad}  out += "}}";',
                    f"{pad}  return out;",
                    f"{pad}}}",
                ])

            raise ValueError(f"AST C++ no soportado: {type(st).__name__}")

        def emit_expr(self, expr):
            if isinstance(expr, ast.Constant):
                if isinstance(expr.value, bool): return "true" if expr.value else "false"
                return str(expr.value)
            if isinstance(expr, ast.Name):
                return expr.id
            if isinstance(expr, ast.UnaryOp):
                if isinstance(expr.op, ast.Not):
                    if isinstance(expr.operand, ast.Name) and "vector" in self.vars_typed.get(expr.operand.id, ""):
                        return f"{expr.operand.id}.empty()"
                    return f"!({self.emit_expr(expr.operand)})"
                if isinstance(expr.op, ast.USub):
                    return f"(-({self.emit_expr(expr.operand)}))"
            if isinstance(expr, ast.IfExp):
                test = self.emit_expr(expr.test)
                if isinstance(expr.test, ast.Name) and "vector" in self.vars_typed.get(expr.test.id, ""):
                    test = f"!{expr.test.id}.empty()"
                return f"(({test}) ? ({self.emit_expr(expr.body)}) : ({self.emit_expr(expr.orelse)}))"
            if isinstance(expr, ast.BinOp):
                l, r = self.emit_expr(expr.left), self.emit_expr(expr.right)
                if isinstance(expr.op, ast.Add): return f"({l} + {r})"
                if isinstance(expr.op, ast.Sub): return f"({l} - {r})"
                if isinstance(expr.op, ast.Mult): return f"({l} * {r})"
                if isinstance(expr.op, ast.Div): return f"(static_cast<double>({l}) / ({r}))"
                if isinstance(expr.op, ast.Mod): return f"({l} % {r})"
                if isinstance(expr.op, ast.Pow): return f"std::pow({l}, {r})"
            if isinstance(expr, ast.BoolOp):
                j = " && " if isinstance(expr.op, ast.And) else " || "
                return "(" + j.join(self.emit_expr(v) for v in expr.values) + ")"
            if isinstance(expr, ast.Compare):
                l = self.emit_expr(expr.left)
                r = self.emit_expr(expr.comparators[0])
                op = expr.ops[0]
                if isinstance(op, ast.Eq): return f"({l} == {r})"
                if isinstance(op, ast.NotEq): return f"({l} != {r})"
                if isinstance(op, ast.Lt): return f"({l} < {r})"
                if isinstance(op, ast.LtE): return f"({l} <= {r})"
                if isinstance(op, ast.Gt): return f"({l} > {r})"
                if isinstance(op, ast.GtE): return f"({l} >= {r})"
            if isinstance(expr, ast.Subscript):
                return f"{self.emit_expr(expr.value)}[static_cast<size_t>({self.emit_expr(expr.slice)})]"
            if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name):
                fn = expr.func.id
                args = [self.emit_expr(a) for a in expr.args]
                if fn == "len": return f"static_cast<long long>({args[0]}.size())"
                if fn == "float": return f"static_cast<double>({args[0]})"
                if fn == "int": return f"static_cast<long long>({args[0]})"
                if fn == "abs": return f"std::abs({args[0]})"
                if fn == "max": return f"std::max({', '.join(f'static_cast<double>({a})' if i == 0 and len(args)==2 else a for i,a in enumerate(args))})" if len(args)==2 else f"std::max({args[0]})"
                if fn == "min": return f"std::min({', '.join(args)})"
                if fn == "round":
                    if len(args) == 1: return f"static_cast<long long>(std::llround({args[0]}))"
                    return f"(std::round(({args[0]}) * std::pow(10.0, {args[1]})) / std::pow(10.0, {args[1]}))"
            raise ValueError(f"Expresión C++ no soportada: {type(expr).__name__}")

    emitter = CppEmitter()
    fn_body = emitter.emit_fn(compute_fn)

    cpp_code = f"""// Transpilado dinámicamente desde AST Python por NOVA ENGINE -> C++17 (-O3)
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cctype>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <sys/resource.h>
#include <vector>

struct Payload {{
{chr(10).join(fields_cpp)}
}};

static void skipWs(const std::string& s, size_t& pos) {{
  while (pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos]))) ++pos;
}}

static std::vector<double> parseNumberArray(const std::string& s, size_t& pos) {{
  std::vector<double> out;
  skipWs(s, pos);
  if (pos >= s.size() || s[pos] != '[') return out;
  ++pos;
  while (pos < s.size()) {{
    skipWs(s, pos);
    if (s[pos] == ']') {{ ++pos; break; }}
    size_t nextPos = 0;
    double val = std::stod(s.substr(pos), &nextPos);
    if (nextPos == 0) break;
    out.push_back(val);
    pos += nextPos;
    skipWs(s, pos);
    if (pos < s.size() && s[pos] == ',') ++pos;
  }}
  return out;
}}

static std::vector<std::string> parseStringArray(const std::string& s, size_t& pos) {{
  std::vector<std::string> out;
  skipWs(s, pos);
  if (pos >= s.size() || s[pos] != '[') return out;
  ++pos;
  while (pos < s.size()) {{
    skipWs(s, pos);
    if (s[pos] == ']') {{ ++pos; break; }}
    if (s[pos] == '"') {{
      ++pos;
      std::string item;
      while (pos < s.size() && s[pos] != '"') {{
        if (s[pos] == '\\\\' && pos + 1 < s.size()) ++pos;
        item.push_back(s[pos++]);
      }}
      if (pos < s.size() && s[pos] == '"') ++pos;
      out.push_back(item);
    }} else {{
      ++pos;
    }}
    skipWs(s, pos);
    if (pos < s.size() && s[pos] == ',') ++pos;
  }}
  return out;
}}

static Payload parsePayload(const std::string& s) {{
  Payload p;
  auto findKey = [&](const std::string& key) -> size_t {{
    std::string quoted = "\\"" + key + "\\"";
    size_t k = s.find(quoted);
    if (k == std::string::npos) return std::string::npos;
    size_t colon = s.find(':', k + quoted.size());
    return colon == std::string::npos ? std::string::npos : colon + 1;
  }};
{chr(10).join(parsers_cpp)}
  return p;
}}

static std::string formatJsonVal(double v) {{
  std::ostringstream os;
  os << std::fixed << std::setprecision(6) << v;
  return os.str();
}}

static std::string formatJsonVal(long long v) {{
  return std::to_string(v);
}}

static std::string formatJsonVal(int v) {{
  return std::to_string(v);
}}

static std::string computeJson(const Payload& p) {{
{fn_body}
  return "{{}}";
}}

int main(int argc, char** argv) {{
  std::ostringstream ss;
  ss << std::cin.rdbuf();
  std::string raw = ss.str();
  if (raw.empty()) raw = "{{}}";
  Payload p = parsePayload(raw);

  int benchIters = 0;
  if (argc >= 3 && std::string(argv[1]) == "--bench") {{
    benchIters = std::max(1, std::stoi(argv[2]));
  }}

  if (benchIters > 0) {{
    volatile size_t sink = computeJson(p).size();
    (void)sink;
    std::cout << "{{\\"latencies\\":[";
    for (int i = 0; i < benchIters; ++i) {{
      auto t0 = std::chrono::steady_clock::now();
      std::string res = computeJson(p);
      auto t1 = std::chrono::steady_clock::now();
      double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
      if (i > 0) std::cout << ",";
      std::cout << std::fixed << std::setprecision(4) << ms;
    }}
    struct rusage ru{{}};
    getrusage(RUSAGE_SELF, &ru);
    std::cout << "],\\"memoryKb\\":" << ru.ru_maxrss << "}}\\n";
    return 0;
  }}

  auto t0 = std::chrono::steady_clock::now();
  std::string outJson = computeJson(p);
  auto t1 = std::chrono::steady_clock::now();
  double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
  struct rusage ru{{}};
  getrusage(RUSAGE_SELF, &ru);

  if (!outJson.empty() && outJson.back() == '}}') {{
    outJson.pop_back();
    std::ostringstream extra;
    extra << std::fixed << std::setprecision(6)
          << ",\\"__nova_compute_ms\\":" << ms
          << ",\\"__nova_memory_kb\\":" << ru.ru_maxrss << "}}";
    outJson += extra.str();
  }}
  std::cout << outJson << "\\n";
  return 0;
}}
"""
    return {"supported": True, "code": cpp_code}

if mode == "analyze":
    print(json.dumps(analyze_ast(tree)))
elif mode == "opt_py":
    print(json.dumps(optimize_python_source(tree, source)))
elif mode == "to_js":
    try:
        print(json.dumps(py_to_js(tree)))
    except Exception as exc:
        print(json.dumps({"supported": False, "reason": str(exc)}))
elif mode == "to_cpp":
    try:
        print(json.dumps(py_to_cpp(tree, contract)))
    except Exception as exc:
        print(json.dumps({"supported": False, "reason": str(exc)}))
`;

function runAstTool<T>(mode: 'analyze' | 'opt_py' | 'to_js' | 'to_cpp', sourceCode: string, contract?: unknown): T {
  const out = execFileSync(
    'python3',
    ['-c', PYTHON_AST_ENGINE, mode, JSON.stringify(contract ?? {})],
    {
      input: sourceCode,
      encoding: 'utf8',
      timeout: 6000,
    },
  );
  return JSON.parse(out) as T;
}

export function analyzePythonAst(sourceCode: string): AstAnalysisResult | null {
  try {
    return runAstTool<AstAnalysisResult>('analyze', sourceCode);
  } catch {
    return null;
  }
}

export function buildAstDrivenCandidate(
  mod: ModuleRecord,
  baselineCode: string,
  preferredTarget?: SupportedLanguage,
): EngineCandidateResult | null {
  // 1. If Python module: try same-language AST optimization first when search/serialization pattern exists
  if (mod.primaryLanguage === 'python') {
    const analysis = analyzePythonAst(baselineCode);
    if (
      analysis &&
      preferredTarget !== 'cpp' &&
      preferredTarget !== 'nodejs' &&
      (analysis.hasNestedLoopLookup || analysis.hasRedundantJsonRoundtrip)
    ) {
      const pyOpt = runAstTool<{ supported: boolean; code: string; changes: string[] }>('opt_py', baselineCode);
      if (pyOpt.supported) {
        return {
          language: 'python',
          strategy: 'code_same_lang',
          code: pyOpt.code,
          notes: `Optimización AST determinista en Python: ${pyOpt.changes.join('; ')}.`,
          aiAssisted: false,
          engineMethod: 'ast_same_lang',
        };
      }
    }

    // 2. Try dynamic Python-AST -> C++17 native transpiler for CPU-bound numeric contracts
    if (preferredTarget !== 'nodejs' && (mod.workloadKind === 'cpu_bound' || preferredTarget === 'cpp')) {
      const cppRes = runAstTool<{ supported: boolean; code?: string; reason?: string }>(
        'to_cpp',
        baselineCode,
        mod.contract,
      );
      if (cppRes.supported && cppRes.code) {
        return {
          language: 'cpp',
          strategy: 'language_rewrite',
          code: cppRes.code,
          notes: 'Transpilación dinámica AST Python -> C++17 (-O3) generada desde el árbol sintáctico real del módulo.',
          aiAssisted: false,
          engineMethod: 'ast_transpile_cpp',
        };
      }
    }

    // 3. Fallback & general-purpose AST transpiler: Python-AST -> Node.js / V8 ESM
    const jsRes = runAstTool<{ supported: boolean; code?: string; reason?: string }>('to_js', baselineCode);
    if (jsRes.supported && jsRes.code) {
      return {
        language: 'nodejs',
        strategy: 'language_rewrite',
        code: jsRes.code,
        notes: 'Transpilación general AST Python -> JavaScript V8 (ES Module) generada dinámicamente sin plantillas fijas.',
        aiAssisted: false,
        engineMethod: 'ast_transpile_js',
      };
    }

    // 4. Last deterministic same-lang try if AST JS declined
    const pyOpt = runAstTool<{ supported: boolean; code: string; changes: string[] }>('opt_py', baselineCode);
    if (pyOpt.supported) {
      return {
        language: 'python',
        strategy: 'code_same_lang',
        code: pyOpt.code,
        notes: `Optimización AST en Python: ${pyOpt.changes.join('; ')}.`,
        aiAssisted: false,
        engineMethod: 'ast_same_lang',
      };
    }
  }

  return null;
}
