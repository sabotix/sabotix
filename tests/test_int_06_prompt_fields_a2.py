"""INT-06-A2: the lock on what the evidence blocks and the parser helper's prompt carry.

INT-06-A (`tests/test_int_06_prompt_fields.py`) locks the prompt builders of `services/ai_review_service.py`. Three
places that also reach a model provider are not covered there (section 8 of `docs/ai-gateway-protocol.md` points
here). This test closes them, the same way: it reads the source with `ast` (it never imports or runs the
services), reads the rows of sections 8.1 and 8.2 of the document, and compares them in both directions.

- the advisory evidence: the keys `collect_advisory_evidence` and `no_advisory_source_evidence` build (and
  `_evaluate_package_match`'s result they merge), and `content_check_evidence`'s block;
- the CPE block: `cpe_check_service.evidence_for_ai` and the helpers whose dictionaries it passes on whole
  (`_history_for_ai`, `_control_evidence`), the repository entries of `cpe_artifact_service`, and the size bounds;
- the PARSE-14 parser helper: the prompt functions of `services/parser_builder_prompt.py`, the call that hands the
  prompt to the model, and the skeleton writer and redaction rules of `services/parser_builder_service.py` (every
  line the writer appends, every return of the redactor, the constants that decide which example values are kept).

The facts, per section (a section is one function or class, or a named group of constants):

- `key`: a key path of a dictionary the function returns, `a.b` for a key of `a`, `a[].b` for a key of the items of the
  list `a`. Containers count as keys. Found through literals, `x['k'] = v`, `x.update(f(...))` (the returned dictionary
  of a function of the same module), `x.append(d)` and a dictionary comprehension over a tuple of key names;
- `nested`: an assignment into a nested dictionary (`x['a']['b'] = v`): a trim of an existing key, listed so that a new
  one cannot appear unseen;
- `return`: a return of a call (a second source of the dictionary), or, in the redaction functions, every return value;
- `attr`, `param`, `expr`, `part`, `append`, `call`, `cond`, `field`, `const`: as the document's section 8.2 says.

For the evidence sections (document 8.1) a variable that is renamed, a dictionary whose keys are reordered or a line that
is reformatted changes no fact; a key added or removed or a new return does. The parser sections (8.2) are source text by
design (`append`, `expr`, `return`, `cond`, `call` rows are the unparsed expressions): a renamed variable there is a
changed row, because the expression is the redaction policy. A new line appended to the skeleton, a new return of the
redactor and a new constant value fail either way.

Pure: no database, no app.
"""
import ast
import re
import unittest

from tests.test_int_06_prompt_paths import DOC, GATEWAY_BODY_LIMIT_BYTES, ROOT, _chain, _logger_nodes, _maximal

SERVICES = ROOT / 'services'
SOURCES = {
    'advisory': SERVICES / 'advisory_evidence_service.py',
    'cpe': SERVICES / 'cpe_check_service.py',
    'cpe_artifact': SERVICES / 'cpe_artifact_service.py',
    'history': SERVICES / 'cpe_product_history.py',
    'builder': SERVICES / 'parser_builder_service.py',
    'prompt': SERVICES / 'parser_builder_prompt.py',
}

#: The REDACTION calls: the only way a value of the report becomes text of the skeleton.
REDACTOR_CALLS = ('self.redactor.value', 'self.redactor.key', 'redactor.value', 'redactor.key')


def _section(module, name, extractor, **options):
    return {'module': module, 'name': name, 'extractor': extractor, **options}


#: key (the heading code text in the document) -> how its facts are read.
SECTIONS = {
    # -- the advisory evidence -------------------------------------------------------------------------------------
    'advisory_evidence_service.collect_advisory_evidence':
        _section('advisory', 'collect_advisory_evidence', 'tree'),
    'advisory_evidence_service.no_advisory_source_evidence':
        _section('advisory', 'no_advisory_source_evidence', 'tree', roots=('finding',), calls=('finding_os',),
                 extra=('attr', 'call')),
    'advisory_evidence_service.content_check_evidence':
        _section('advisory', 'content_check_evidence', 'tree', roots=('verdict',), extra=('attr',)),
    # FREV-01: `evidence['cve_record']`, the inner keys and the per-entry keys of cvss, cwe_ids, references,
    # description, epss and kev (`published_at` and `modified_at` come from `_dated`, a function of the module).
    'advisory_evidence_service.cve_record_evidence':
        _section('advisory', 'cve_record_evidence', 'tree', roots=('finding',), extra=('attr',)),
    'advisory_evidence_service.cve_record_bounds':
        _section(None, None, 'consts', consts=tuple(('advisory', n) for n in (
            'CVE_RECORD_KEYS', 'CVE_RECORD_DESCRIPTION_CHARS', 'CVE_RECORD_MAX_CVSS', 'CVE_RECORD_MAX_REFERENCES',
            '_CVE_RECORD_URL_CHARS'))),
    # -- the CPE block ---------------------------------------------------------------------------------------------
    'cpe_check_service.evidence_for_ai':
        _section('cpe', 'evidence_for_ai', 'tree', roots=('finding', 'verdict'), extra=('attr',)),
    'cpe_check_service._history_for_ai': _section('cpe', '_history_for_ai', 'tree'),
    'cpe_check_service._control_evidence': _section('cpe', '_control_evidence', 'tree'),
    'cpe_artifact_service.repo_entries': _section('cpe_artifact', None, 'dict_keys_with', key='repo'),
    'cpe_check_service.bounds': _section(None, None, 'consts', consts=(('cpe', 'AI_EVIDENCE_MAX_CHARS'),
                                                                         ('history', 'HISTORY_AI_MAX_CHARS'))),
    # -- the PARSE-14 parser helper --------------------------------------------------------------------------------
    'parser_builder_prompt.build_prompt':
        _section('prompt', 'build_prompt', 'py', kinds=('param', 'expr', 'attr', 'part'), roots=('skeleton',)),
    'parser_builder_prompt.build_repair_prompt':
        _section('prompt', 'build_repair_prompt', 'py', kinds=('param', 'expr', 'attr', 'part'), roots=('skeleton',)),
    'parser_builder_prompt._skeleton_block':
        _section('prompt', '_skeleton_block', 'py', kinds=('param', 'expr', 'attr'), roots=('skeleton',)),
    'parser_builder_service.propose':
        _section('builder', 'propose', 'py', kinds=('call',),
                 calls=('complete', 'prompts.build_prompt', 'prompts.build_repair_prompt')),
    'parser_builder_service.skeleton':
        _section('builder', 'skeleton', 'py', kinds=('param', 'call'), calls=('Skeleton',)),
    'parser_builder_service.Skeleton': _section('builder', 'Skeleton', 'fields'),
    'parser_builder_service._render_skeleton':
        _section('builder', '_render_skeleton', 'py', kinds=('append', 'expr', 'call'), calls=REDACTOR_CALLS),
    'parser_builder_service._SkeletonWriter._examples':
        _section('builder', '_SkeletonWriter._examples', 'py', kinds=('call',), calls=REDACTOR_CALLS),
    'parser_builder_service._SkeletonWriter.json':
        _section('builder', '_SkeletonWriter.json', 'py', kinds=('append', 'expr', 'call'), calls=REDACTOR_CALLS),
    'parser_builder_service._SkeletonWriter._object':
        _section('builder', '_SkeletonWriter._object', 'py', kinds=('append', 'expr', 'call'), calls=REDACTOR_CALLS),
    'parser_builder_service._SkeletonWriter.xml':
        _section('builder', '_SkeletonWriter.xml', 'py', kinds=('append', 'expr', 'call'), calls=REDACTOR_CALLS),
    'parser_builder_service.Redactor.value':
        _section('builder', 'Redactor.value', 'py', kinds=('return', 'cond')),
    'parser_builder_service.Redactor.key':
        _section('builder', 'Redactor.key', 'py', kinds=('return', 'cond')),
    'parser_builder_service._example_key': _section('builder', '_example_key', 'py', kinds=('return',)),
    'parser_builder_service._keepable': _section('builder', '_keepable', 'py', kinds=('return', 'cond')),
    'parser_builder_service.policy':
        _section(None, None, 'consts', consts=tuple(('builder', n) for n in (
            'SKELETON_MAX_BYTES', 'SKELETON_SAMPLES', 'SKELETON_DEPTH', 'SKELETON_FALLBACK_SAMPLES',
            'SKELETON_FALLBACK_DEPTH', 'SKELETON_ARRAY_ITEMS', 'SKELETON_KEEP_WIDTH', 'SKELETON_KEY_WIDTH',
            'STRUCTURE_MAX_KEYS', 'SECRET_KEY_RE', 'TEXT_KEY_RE', 'EXAMPLE_KEY_SUFFIXES', '_KEEP_RE'))),
}
#: The sections that describe evidence (not the parser helper's redaction): none of them masks anything.
EVIDENCE_SECTIONS = tuple(k for k in SECTIONS if k.split('.')[0] in
                          ('advisory_evidence_service', 'cpe_check_service', 'cpe_artifact_service'))
KINDS = ('key', 'nested', 'return', 'attr', 'param', 'expr', 'part', 'append', 'call', 'cond', 'field', 'const')


# --- reading the code ----------------------------------------------------------------------------------------------

def load(texts=None):
    """{module key: ast tree}; `texts` replaces the source of a module (the self-tests' modified copies)."""
    texts = texts or {}
    return {key: ast.parse(texts[key] if key in texts else path.read_text(encoding='utf-8'))
            for key, path in SOURCES.items()}


def _source(key):
    return SOURCES[key].read_text(encoding='utf-8')


def _find(tree, qualified):
    """A module-level function, a class, or `Class.method`."""
    head, _, method = qualified.partition('.')
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name == head:
            if not method:
                return node
            for sub in node.body:
                if isinstance(sub, ast.FunctionDef) and sub.name == method:
                    return sub
    raise AssertionError(f'{qualified} is not in the module: renamed or removed? Update SECTIONS and the document')


def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return '.'.join(reversed(parts))
    return None


def _shallow(fn):
    """Every node of a function that is not inside a nested function or lambda."""
    stack = list(ast.iter_child_nodes(fn))
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            stack.extend(ast.iter_child_nodes(node))


def _str_tuple(node, constants):
    """The string names of a tuple/list literal (a `*NAME` of a module constant included), else None."""
    if isinstance(node, ast.Name):
        return constants.get(node.id)
    if not isinstance(node, (ast.Tuple, ast.List)):
        return None
    names = []
    for element in node.elts:
        if isinstance(element, ast.Constant) and isinstance(element.value, str):
            names.append(element.value)
        elif isinstance(element, ast.Starred) and isinstance(element.value, ast.Name):
            names.extend(constants.get(element.value.id) or ['*'])
        else:
            names.append('*')
    return names


class _Env:
    """What a function assigns to its names, and what is stored into, updated with or appended to them."""

    def __init__(self, fn, module):
        self.module = module
        self.functions = {n.name: n for n in module.body if isinstance(n, ast.FunctionDef)}
        self.constants = {}
        for n in module.body:
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                names = _str_tuple(n.value, {})
                if names is not None:
                    self.constants[n.targets[0].id] = names
        self.assigns, self.stores, self.nested, self.updates, self.appends = {}, {}, set(), {}, {}
        for node in _shallow(fn):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    self._target(target, node.value)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and isinstance(node.func.value, ast.Name) and node.args:
                name, method = node.func.value.id, node.func.attr
                if method == 'update':
                    self.updates.setdefault(name, []).append(node.args[0])
                elif method == 'append':
                    self.appends.setdefault(name, []).append(node.args[0])
                elif method == 'setdefault' and isinstance(node.args[0], ast.Constant):
                    self.stores.setdefault(name, []).append(
                        (str(node.args[0].value), node.args[1] if len(node.args) > 1 else None))

    def _target(self, target, value):
        if isinstance(target, ast.Name):
            self.assigns.setdefault(target.id, []).append(value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._target(element, None)
        elif isinstance(target, ast.Subscript):
            chain, node = [], target
            while isinstance(node, ast.Subscript):
                key = node.slice
                chain.append(key.value if isinstance(key, ast.Constant) and isinstance(key.value, str) else None)
                node = node.value
            if not isinstance(node, ast.Name):
                return
            chain.reverse()
            if len(chain) == 1:
                self.stores.setdefault(node.id, []).append((chain[0], value))
            elif None not in chain:
                self.nested.add('.'.join(chain))


#: The helpers whose returned dictionary is the value of a key (opt-in: other sections pass such values on whole and
#: say so in their rows). `_dated` builds the entries of `cve_record.published_at` and `.modified_at`.
FOLLOWED_CALLS = ('_dated',)


def _join(path, key):
    return f'{path}.{key}' if path else key


def _comp_keys(node, env):
    """The keys of `{k: ... for k in ('a', 'b')}`."""
    generator = node.generators[0]
    names = _str_tuple(generator.iter, env.constants)
    if (names is not None and isinstance(node.key, ast.Name) and isinstance(generator.target, ast.Name)
            and node.key.id == generator.target.id):
        return names
    return ['*']


def _paths(node, path, env, seen=frozenset()):
    """The key paths of a value that is (or may be) a dictionary, or a list of them."""
    out = set()
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
        node = node.value                                                    # a[:5]
    if isinstance(node, ast.Dict):
        for key, value in zip(node.keys, node.values):
            if key is None:                                                  # **spread
                out |= _paths(value, path, env, seen)
                continue
            name = key.value if isinstance(key, ast.Constant) and isinstance(key.value, str) else '*'
            out.add(_join(path, name))
            out |= _paths(value, _join(path, name), env, seen)
    elif isinstance(node, ast.DictComp):
        out |= {_join(path, key) for key in _comp_keys(node, env)}
    elif isinstance(node, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
        out |= _paths(node.elt, path + '[]', env, seen)
    elif isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for element in node.elts:
            out |= _paths(element, path + '[]', env, seen)
    elif isinstance(node, ast.IfExp):
        out |= _paths(node.body, path, env, seen) | _paths(node.orelse, path, env, seen)
    elif isinstance(node, ast.BoolOp):
        for value in node.values:
            out |= _paths(value, path, env, seen)
    elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in FOLLOWED_CALLS
          and node.func.id in env.functions and node.func.id not in seen):
        # A value built by a named function of the same module (`_dated(...)`): the keys that function returns.
        out |= _returned(env.functions[node.func.id], path, env.module, seen | {node.func.id})
    elif isinstance(node, ast.Name) and node.id not in seen:
        seen = seen | {node.id}
        for value in env.assigns.get(node.id, []):
            if value is not None:
                out |= _paths(value, path, env, seen)
        for key, value in env.stores.get(node.id, []):
            name = '*' if key is None else key
            out.add(_join(path, name))
            if value is not None:
                out |= _paths(value, _join(path, name), env, seen)
        for argument in env.updates.get(node.id, []):
            out |= _merged(argument, path, env, seen)
        for argument in env.appends.get(node.id, []):
            out |= _paths(argument, path + '[]', env, seen)
    return out


def _merged(argument, path, env, seen):
    """`x.update(argument)`: a name bound to a call of a function of the module contributes that function's keys."""
    if isinstance(argument, ast.Name) and argument.id not in seen:
        out = set()
        for value in env.assigns.get(argument.id, []):
            out |= _merged(value, path, env, seen | {argument.id})
        return out
    if isinstance(argument, ast.Call) and isinstance(argument.func, ast.Name) and argument.func.id in env.functions:
        return _returned(env.functions[argument.func.id], path, env.module)
    return _paths(argument, path, env, seen) if argument is not None else set()


def _returned(fn, path, module, seen=frozenset()):
    env = _Env(fn, module)
    out = set()
    for node in _shallow(fn):
        if isinstance(node, ast.Return) and node.value is not None:
            out |= _paths(node.value, path, env, seen)
    return out


def _tree_facts(fn, module, spec):
    env = _Env(fn, module)
    facts = {('key', p) for p in _returned(fn, '', module)}
    facts |= {('nested', p) for p in env.nested}
    for node in _shallow(fn):
        if isinstance(node, ast.Return) and isinstance(node.value, ast.Call):
            facts.add(('return', f'{_dotted(node.value.func) or "<call>"}(...)'))
    facts |= _py_facts(fn, spec.get('extra', ()), spec.get('roots', ()), spec.get('calls', ()))
    return facts


def _py_facts(fn, kinds, roots, calls):
    skip = _logger_nodes(fn)
    facts, chains = set(), set()
    arguments = fn.args
    if 'param' in kinds:
        facts.update(('param', a.arg) for a in arguments.posonlyargs + arguments.args + arguments.kwonlyargs
                     if a.arg not in ('self', 'cls'))
    method_calls = {id(n.func) for n in ast.walk(fn) if isinstance(n, ast.Call)}
    for node in ast.walk(fn):
        if id(node) in skip:
            continue
        if 'expr' in kinds and isinstance(node, ast.FormattedValue):
            facts.add(('expr', ast.unparse(node.value)))
        if 'attr' in kinds:
            if isinstance(node, ast.Attribute) and id(node) not in method_calls:     # `x.y.isoformat()` reads `x.y`
                chain = _chain(node)
                if chain and chain.split('.')[0] in roots:
                    chains.add(chain)
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'getattr'
                  and len(node.args) > 1 and isinstance(node.args[0], ast.Name) and node.args[0].id in roots
                  and isinstance(node.args[1], ast.Constant)):
                facts.add(('attr', f'{node.args[0].id}.{node.args[1].value}'))
        # Only `.append(...)`/`.extend(...)` on a name that ends in `lines` is seen: a line added to the skeleton by
        # another route (`+=` on a string, `.insert`, a different attribute name) is not. Redactor.value/key returns, the
        # `expr` facts and the policy constants still cover where the text comes from.
        if ('append' in kinds and isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in ('append', 'extend') and (_dotted(node.func.value) or '').endswith('lines')):
            facts.update(('append', ast.unparse(a)) for a in node.args)
        if 'call' in kinds and isinstance(node, ast.Call) and _dotted(node.func) in calls:
            facts.add(('call', ast.unparse(node)))
        if 'part' in kinds and isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr == 'join' and node.args and isinstance(node.args[0], ast.List):
            facts.update(('part', ast.unparse(e)) for e in node.args[0].elts
                         if not isinstance(e, (ast.Constant, ast.JoinedStr)))
        if 'return' in kinds and isinstance(node, ast.Return) and node.value is not None:
            facts.add(('return', ast.unparse(node.value)))
        if 'cond' in kinds and isinstance(node, ast.If):
            facts.add(('cond', ast.unparse(node.test)))
    facts.update(('attr', c) for c in _maximal(chains))
    return facts


def _const_text(node):
    if isinstance(node, ast.Call) and _dotted(node.func) == 're.compile' and node.args:
        return ast.unparse(node.args[0])
    return ast.unparse(node)


def _const_facts(trees, spec):
    facts = set()
    for module, name in spec['consts']:
        found = [n for n in trees[module].body if isinstance(n, ast.Assign) and len(n.targets) == 1
                 and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name]
        if found:
            facts.add(('const', f'{name} = {_const_text(found[0].value)}'))
    return facts


def section_facts(trees, key):
    spec = SECTIONS[key]
    if spec['extractor'] == 'consts':
        return _const_facts(trees, spec)
    tree = trees[spec['module']]
    if spec['extractor'] == 'dict_keys_with':
        return {('key', k.value) for node in ast.walk(tree) if isinstance(node, ast.Dict)
                and any(isinstance(x, ast.Constant) and x.value == spec['key'] for x in node.keys)
                for k in node.keys if isinstance(k, ast.Constant) and isinstance(k.value, str)}
    node = _find(tree, spec['name'])
    if spec['extractor'] == 'fields':
        return {('field', n.target.id) for n in node.body if isinstance(n, ast.AnnAssign)}
    if spec['extractor'] == 'tree':
        return _tree_facts(node, tree, spec)
    return _py_facts(node, spec['kinds'], spec.get('roots', ()), spec.get('calls', ()))


def code_facts(texts=None):
    trees = load(texts)
    return {key: section_facts(trees, key) for key in SECTIONS}


# --- reading the inventory -----------------------------------------------------------------------------------------

_HEADING = re.compile(r'^#{3,4} `([A-Za-z_]\w*(?:\.\w+)+)`')
_ROW = re.compile(r'^\| `(' + '|'.join(KINDS) + r')` \| `(.+?)` \| (.*?) \| (yes[^|]*|no|-) \| (.*?) \|\s*$')


def inventory(text=None):
    """{section key: [(kind, source, carries, masked, bound)]} from sections 8.1 and 8.2 of the document."""
    text = DOC.read_text(encoding='utf-8') if text is None else text
    rows, current = {}, None
    for line in text.splitlines():
        heading = _HEADING.match(line)
        if heading:
            current = heading.group(1)
            rows.setdefault(current, [])
            continue
        if line.startswith('#'):
            current = None
            continue
        row = _ROW.match(line)
        if row and current:
            kind, source, carries, masked, bound = row.groups()
            rows[current].append((kind, source.replace('\\|', '|'), carries, masked, bound))
    return rows


def _diff(code, rows):
    code = set(code)
    listed = [(kind, source) for kind, source, *_ in rows]
    return sorted(code - set(listed)), sorted(set(listed) - code), sorted({r for r in listed if listed.count(r) > 1})


def differences(texts=None):
    facts, rows = code_facts(texts), inventory()
    return {key: _diff(facts[key], rows.get(key, ())) for key in SECTIONS}


# --- the self-tests' modified copies -------------------------------------------------------------------------------

def _replaced(module, old, new):
    text = _source(module)
    assert text.count(old) == 1, f'the probe moved in {SOURCES[module].name}: pick another line ({old[:60]!r})'
    return text.replace(old, new)


class _Rename(ast.NodeTransformer):
    """Renames local variables inside the named functions only, and reverses the key order of every dictionary."""

    def __init__(self, renames):
        self.renames = renames            # {function name: {old: new}}
        self.current = {}

    def visit_FunctionDef(self, node):
        saved, self.current = self.current, self.renames.get(node.name, self.current)
        self.generic_visit(node)
        self.current = saved
        return node

    def visit_Name(self, node):
        if node.id in self.current:
            node.id = self.current[node.id]
        return node

    def visit_Dict(self, node):
        self.generic_visit(node)
        node.keys, node.values = node.keys[::-1], node.values[::-1]
        return node


class EvidenceAndParserInventoryTest(unittest.TestCase):

    def test_every_section_the_document_lists_is_a_known_one_and_the_other_way_round(self):
        rows = inventory()
        self.assertEqual(sorted(set(rows) - set(SECTIONS)), [],
                         'the document has a section 8.1/8.2 table for something that is not locked')
        self.assertEqual(sorted(set(SECTIONS) - set(rows)), [], 'a locked section has no table in the document')
        for key, section_rows in rows.items():
            self.assertTrue(section_rows, f'{key}: the table has no rows the parser could read')

    def test_every_field_in_the_code_is_in_the_inventory_and_the_other_way_round(self):
        problems = []
        for key, (added, removed, duplicated) in differences().items():
            if added:
                problems.append(f'{key}: the code has, the inventory lacks: {added}')
            if removed:
                problems.append(f'{key}: the inventory has, the code no longer has: {removed}')
            if duplicated:
                problems.append(f'{key}: listed twice: {duplicated}')
        self.assertEqual(problems, [],
                         'docs/ai-gateway-protocol.md sections 8.1 and 8.2 and the code disagree about what the '
                         'evidence blocks and the parser helper prompt carry. For a new field: add its row (what it '
                         'carries, whether it is masked, its bound), check the data-processing agreement still says '
                         'the truth, and check the gateway body limit.')

    def test_every_row_says_what_it_carries(self):
        for key, section_rows in inventory().items():
            for kind, source, carries, masked, bound in section_rows:
                self.assertTrue(carries.strip() and carries.strip() != '-', f'{key}: {kind} {source}: carries nothing')

    def test_the_lock_turns_red_for_an_added_field_in_each_place(self):
        """A lock is only worth having if it fails: add a field to a copy of each source and compare."""
        probes = [
            # (modified module, the section, the fact that must show up as added)
            ('advisory', 'advisory_evidence_service.collect_advisory_evidence', ('key', 'owner_email'),
             _replaced('advisory', "        'source': 'github_advisory_database',",
                       "        'source': 'github_advisory_database',\n        'owner_email': None,")),
            ('advisory', 'advisory_evidence_service.collect_advisory_evidence',
             ('key', 'affected_packages[].reporter'),
             _replaced('advisory', "'first_patched_version': r.first_patched_version,",
                       "'first_patched_version': r.first_patched_version,\n                    'reporter': r.reporter,")),
            ('advisory', 'advisory_evidence_service.no_advisory_source_evidence', ('key', 'operating_system.host'),
             _replaced('advisory', "result['operating_system'] = {'family': family, 'release': release}",
                       "result['operating_system'] = {'family': family, 'release': release, 'host': finding.host}")),
            ('advisory', 'advisory_evidence_service.cve_record_evidence', ('key', 'cvss[].reporter'),
             _replaced('advisory', "'sources': list(entry.sources), 'primary': bool(entry.primary),",
                       "'sources': list(entry.sources), 'primary': bool(entry.primary), 'reporter': entry.reporter,")),
            ('advisory', 'advisory_evidence_service.cve_record_evidence', ('key', 'published_at.by'),
             _replaced('advisory', "'independent': source_is_independent(sourced.source)}",
                       "'independent': source_is_independent(sourced.source), 'by': sourced.by}")),
            ('cpe', 'cpe_check_service.evidence_for_ai', ('key', 'owner'),
             _replaced('cpe', "'supporting': ev.get('supporting') or [], 'conflicts': ev.get('conflicts') or [],",
                       "'supporting': ev.get('supporting') or [], 'conflicts': ev.get('conflicts') or [],\n"
                       "        'owner': ev.get('owner'),")),
            ('builder', 'parser_builder_service._SkeletonWriter.xml', ('append', "f'{indent}  raw {texts[0]}'"),
             _replaced('builder', "        if texts:\n            examples = self._examples(shown_tag, texts)",
                       "        if texts:\n            self.lines.append(f'{indent}  raw {texts[0]}')\n"
                       "            examples = self._examples(shown_tag, texts)")),
            ('builder', 'parser_builder_service.Redactor.value', ('return', 'text'),
             _replaced('builder', "        return f'<string len={len(text)}>'", "        return text")),
            ('builder', 'parser_builder_service.policy', ('const', None),
             _replaced('builder', "'severity', 'sev', 'level',", "'severity', 'sev', 'email', 'level',")),
            ('builder', 'parser_builder_service.policy', ('const', None),
             _replaced('builder', "(password|passwd|pass|pwd|", "(password|passwd|pwd|")),
            ('prompt', 'parser_builder_prompt.build_prompt', ('expr', 'skeleton.hosts'),
             _replaced('prompt', "f'Report structure ({skeleton.format}; keys,",
                       "f'Report structure ({skeleton.format} {skeleton.hosts}; keys,")),
        ]
        for module, key, fact, text in probes:
            added, removed, _ = differences({module: text})[key]
            if fact[1] is None:                   # a constant: any changed value is a new row and a missing one
                self.assertTrue([a for a in added if a[0] == 'const'], f'{key}: a changed constant went unseen')
                self.assertTrue([r for r in removed if r[0] == 'const'], f'{key}: the old constant went unseen')
            else:
                self.assertIn(fact, added, f'{key}: {fact} went unseen')

    def test_the_lock_turns_red_for_a_removed_field_and_a_new_return(self):
        removed_text = _replaced('cpe', "        'payload_clean': ev.get('payload_clean'),\n", '')
        added, removed, _ = differences({'cpe': removed_text})['cpe_check_service.evidence_for_ai']
        self.assertIn(('key', 'payload_clean'), removed)
        self.assertEqual(added, [])
        another_source = _replaced('advisory', "        return no_advisory_source_evidence(cve, ecosystem, package_name)",
                                   "        return another_source(cve, ecosystem, package_name)")
        added, removed, _ = differences({'advisory': another_source})['advisory_evidence_service.collect_advisory_evidence']
        self.assertIn(('return', 'another_source(...)'), added)
        self.assertIn(('return', 'no_advisory_source_evidence(...)'), removed)
        nested = _replaced('cpe', "        block['nvd']['ranges'], block['fix_boundary']['boundaries'] = [], []",
                           "        block['nvd']['ranges'], block['fix_boundary']['boundaries'] = [], []\n"
                           "        block['nvd']['owner'] = ev.get('owner')")
        added, _, _ = differences({'cpe': nested})['cpe_check_service.evidence_for_ai']
        self.assertIn(('nested', 'nvd.owner'), added)

    def test_a_harmless_refactor_changes_no_fact(self):
        """Renaming a local variable, reordering the keys of a dictionary and reformatting move nothing."""
        renames = {
            'collect_advisory_evidence': {'result': 'payload', 'packages': 'rows_out', 'match_eval': 'compared'},
            'no_advisory_source_evidence': {'result': 'payload'},
            'cve_record_evidence': {'item': 'row', 'description': 'text_block', 'cvss': 'scores', 'epss': 'ep',
                                    'kev': 'listing', 'references': 'links'},
            'content_check_evidence': {'package': 'entry', 'packages': 'entries', 'meanings': 'explained'},
            '_evaluate_package_match': {'umbrella_details': 'umbrella'},
            'evidence_for_ai': {'block': 'summary', 'history': 'product_history'},
            '_history_for_ai': {'history': 'shown'},
            '_control_evidence': {'out': 'shown'},
        }
        texts = {}
        for module in ('advisory', 'cpe'):
            tree = _Rename(renames).visit(ast.parse(_source(module)))
            texts[module] = ast.unparse(ast.fix_missing_locations(tree))
        before, after = code_facts(), code_facts(texts)
        for key in SECTIONS:
            if SECTIONS[key]['module'] in ('advisory', 'cpe'):
                self.assertEqual(after[key], before[key], f'{key}: a harmless refactor moved a fact')

    def test_masked_means_a_placeholder_in_the_parser_tables(self):
        """Section 8.2: `yes` is a claim that the value was replaced by a placeholder. It may stand only on a return of
        `Redactor.value` or `Redactor.key` whose value is a placeholder literal (`'<redacted>'`, `f'<text len=..>'`,
        `<kind>`, a tuple that starts with one), and every such return must say `yes (<that function>)`. A return that
        passes the report's value on (`json_scalar(...)`, a plain name) and every line, expression or call row is `no`
        or `-`."""
        def placeholder(node):
            if isinstance(node, ast.Constant):
                return isinstance(node.value, str) and node.value.startswith('<')
            if isinstance(node, ast.JoinedStr):
                first = node.values[0] if node.values else None
                return isinstance(first, ast.Constant) and str(first.value).startswith('<')
            if isinstance(node, ast.IfExp):
                return placeholder(node.body) and placeholder(node.orelse)
            if isinstance(node, ast.Tuple):
                return bool(node.elts) and placeholder(node.elts[0])
            return False

        checked = 0
        for key, section_rows in inventory().items():
            if not key.startswith('parser_builder_'):
                continue
            label = key.rsplit('.', 2)[-2] + '.' + key.rsplit('.', 1)[-1]
            for kind, source, _carries, masked, _bound in section_rows:
                expected = None
                if kind == 'return' and key in ('parser_builder_service.Redactor.value',
                                                'parser_builder_service.Redactor.key'):
                    expected = f'yes (`{label}`)' if placeholder(ast.parse(source, mode='eval').body) else 'no'
                    checked += 1
                else:
                    self.assertFalse(masked.startswith('yes'), f'{key}: {kind} {source}: a placeholder claim on a row '
                                                               'that is not a return of the redactor')
                if expected is not None:
                    self.assertEqual(masked, expected, f'{key}: {source}')
        self.assertGreaterEqual(checked, 10, 'the parser tables list almost no redactor returns: nothing was read')

    def test_the_documented_constants_are_the_code_constants(self):
        """The `const` rows compare the whole value; this guards the reading of them (a regular expression keeps its
        pattern text, a product of numbers keeps its written form)."""
        facts = code_facts()['parser_builder_service.policy']
        names = {source.split(' = ')[0] for _, source in facts}
        self.assertEqual(names, {n for _, n in SECTIONS['parser_builder_service.policy']['consts']})
        self.assertIn(('const', 'SKELETON_MAX_BYTES = 24 * 1024'), facts)

    def test_evidence_rows_claim_no_masking_and_the_functions_call_no_masking_function(self):
        """The advisory and CPE evidence is the application's own data and is not masked (document, section 8.1). If one of
        these functions starts masking, the rows' Masked column is wrong: say so in the document."""
        rows = inventory()
        for key in EVIDENCE_SECTIONS:
            for kind, source, _carries, masked, _bound in rows[key]:
                self.assertFalse(masked.startswith('yes'), f'{key}: {source}: marked masked, but nothing masks here')
        masking = re.compile(r'redact|sanitiz|mask', re.I)
        trees = load()
        for key in EVIDENCE_SECTIONS:
            spec = SECTIONS[key]
            if spec['extractor'] != 'tree':
                continue
            for node in ast.walk(_find(trees[spec['module']], spec['name'])):
                if isinstance(node, ast.Call):
                    self.assertFalse(masking.search(_dotted(node.func) or ''),
                                     f'{key} calls a masking function: update the Masked column')

    def test_a_bound_cell_names_a_constant_that_exists(self):
        names = set()
        for tree in load().values():
            names |= {t.id for n in tree.body if isinstance(n, ast.Assign) for t in n.targets
                      if isinstance(t, ast.Name)}
        for key, section_rows in inventory().items():
            for *_, bound in section_rows:
                for name in re.findall(r'`([A-Z][A-Z_]+)`', bound):
                    self.assertIn(name, names, f'{key}: the Bound column names an unknown constant: {name}')

    def test_the_largest_skeleton_fits_the_gateway_body(self):
        """The skeleton is the only report data in the parser prompt and is cut to SKELETON_MAX_BYTES; with the fixed
        text and a repair round's previous definition it stays far below the gateway's 512 KiB body."""
        consts = dict(f[1].split(' = ', 1) for f in code_facts()['parser_builder_service.policy']
                      if f[1].startswith('SKELETON_MAX_BYTES'))
        factors = re.fullmatch(r'(\d+) \* (\d+)', consts['SKELETON_MAX_BYTES'])    # written as a product of literals
        self.assertIsNotNone(factors, 'SKELETON_MAX_BYTES is no longer written as a product of two numbers')
        limit = int(factors.group(1)) * int(factors.group(2))
        self.assertLess(limit * 4, GATEWAY_BODY_LIMIT_BYTES)


if __name__ == '__main__':
    unittest.main()
