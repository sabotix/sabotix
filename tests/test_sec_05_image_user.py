"""SEC-05 image contract: the final runtime instruction is the fixed non-root identity."""
from pathlib import Path
import re


def test_final_stage_ends_with_the_fixed_non_root_user():
    source = (Path(__file__).resolve().parents[1] / '.docker' / 'Dockerfile').read_text()
    logical = re.sub(r'\\\n', ' ', source)
    instructions = [(m.group(1).upper(), m.group(2).strip()) for line in logical.splitlines()
                    if (m := re.match(r'^\s*([a-zA-Z]+)\s+(.+)$', line))]
    last_from = max(i for i, (op, _) in enumerate(instructions) if op == 'FROM')
    final = instructions[last_from:]
    assert final[0][1] == 'python:3.13.18-slim-trixie@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534'
    assert final[-1] == ('USER', '10001:10001')
    assert any(op == 'RUN' and 'groupadd --system --gid 10001' in value
               and 'useradd --system --uid 10001 --gid 10001' in value for op, value in final)
    assert any(op == 'RUN' and 'chown -R root:root /app' in value
               and 'chmod -R u=rwX,go=rX /app' in value for op, value in final)
    assert not any(re.search(r'chown\s+(?:-\w+\s+)*(?:10001|dashboard)', value) for _, value in final)
    assert any(op == 'ENV' and 'PYTHONDONTWRITEBYTECODE=1' in value and 'HOME=/tmp' in value
               and 'XDG_CACHE_HOME=/tmp/.cache' in value for op, value in final)
