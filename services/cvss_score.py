"""CVSS base scores computed from a vector string (CVP-08). Pure Python: no I/O.

`base_score(vector)` returns the base score of a CVSS 3.0, 3.1 or 4.0 vector, or
None when the vector cannot be scored (CVSS 2.0, an unknown version, a missing,
repeated or invalid metric). Threat, temporal, environmental and supplemental
metrics may be present; they are ignored, because the score shown is the BASE
score, as NVD and GitHub show it (for 4.0 that is CVSS-B).

CVSS 3.0 / 3.1: the base equations of the FIRST specifications
(https://www.first.org/cvss/v3.1/specification-document, section 7), with each
version's own rounding: 3.1's integer `Roundup` (Appendix A), 3.0's ceiling.

CVSS 4.0: there is no closed formula; the score comes from FIRST's reference
calculator, whose MacroVector table and interpolation are ported below from
https://github.com/FIRSTdotorg/cvss-v4-calculator (cvss_lookup.js,
max_composed.js, max_severity.js, cvss_score.js; checked 2026-09-29) under its
licence:

    Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice,
       this list of conditions and the following disclaimer.
    2. Redistributions in binary form must reproduce the above copyright notice,
       this list of conditions and the following disclaimer in the documentation
       and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
    AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
    IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
    DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
    FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
    DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
    SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
    CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
    OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
    OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

The port keeps the reference's arithmetic order and its rounding (JavaScript's
`Math.round`, half up), so it reproduces the reference score for every base
vector; the tests pin examples scored by the reference itself.
"""
import math

# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

_V3_BASE = {
    'AV': 'NALP', 'AC': 'LH', 'PR': 'NLH', 'UI': 'NR', 'S': 'UC', 'C': 'HLN', 'I': 'HLN', 'A': 'HLN',
}
_V3_OTHER = frozenset({'E', 'RL', 'RC', 'CR', 'IR', 'AR', 'MAV', 'MAC', 'MPR', 'MUI', 'MS', 'MC', 'MI', 'MA'})
_V4_BASE = {
    'AV': 'NALP', 'AC': 'LH', 'AT': 'NP', 'PR': 'NLH', 'UI': 'NPA',
    'VC': 'HLN', 'VI': 'HLN', 'VA': 'HLN', 'SC': 'HLN', 'SI': 'HLN', 'SA': 'HLN',
}
_V4_OTHER = frozenset({'E', 'CR', 'IR', 'AR', 'MAV', 'MAC', 'MAT', 'MPR', 'MUI', 'MVC', 'MVI', 'MVA',
                       'MSC', 'MSI', 'MSA', 'S', 'AU', 'R', 'V', 'RE', 'U'})


def _parse(body, base, other):
    """{metric: value} of the base metrics, or None when the vector is not well formed."""
    metrics = {}
    for part in body.split('/'):
        key, sep, value = part.partition(':')
        if not sep or not key or not value or key in metrics:
            return None
        if key in base:
            if value not in base[key]:
                return None
        elif key not in other:
            return None
        metrics[key] = value
    if any(key not in metrics for key in base):
        return None
    return {key: metrics[key] for key in base}


def base_score(vector):
    """The base score of a CVSS 3.0/3.1/4.0 vector, or None when it cannot be scored."""
    if not isinstance(vector, str):
        return None
    prefix, _, body = vector.strip().partition('/')
    if prefix in ('CVSS:3.0', 'CVSS:3.1'):
        metrics = _parse(body, _V3_BASE, _V3_OTHER)
        return None if metrics is None else _score_v3(metrics, prefix == 'CVSS:3.1')
    if prefix == 'CVSS:4.0':
        metrics = _parse(body, _V4_BASE, _V4_OTHER)
        return None if metrics is None else _score_v4(metrics)
    return None


def rating(score):
    """The qualitative rating of a base score (same scale in 3.x and 4.0), or '' without one."""
    if score is None:
        return ''
    if score >= 9.0:
        return 'Critical'
    if score >= 7.0:
        return 'High'
    if score >= 4.0:
        return 'Medium'
    if score > 0:
        return 'Low'
    return 'None'


# ---------------------------------------------------------------------------
# CVSS 3.0 / 3.1
# ---------------------------------------------------------------------------

_AV = {'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.2}
_AC = {'L': 0.77, 'H': 0.44}
_PR_UNCHANGED = {'N': 0.85, 'L': 0.62, 'H': 0.27}
_PR_CHANGED = {'N': 0.85, 'L': 0.68, 'H': 0.5}
_UI = {'N': 0.85, 'R': 0.62}
_CIA = {'H': 0.56, 'L': 0.22, 'N': 0.0}


def _roundup_31(value):
    """CVSS 3.1 Appendix A: the smallest one-decimal number >= value, free of float error."""
    integer = round(value * 100000)
    if integer % 10000 == 0:
        return integer / 100000.0
    return (math.floor(integer / 10000) + 1) / 10.0


def _roundup_30(value):
    return math.ceil(value * 10) / 10


def _score_v3(m, is_31):
    changed = m['S'] == 'C'
    iss = 1 - ((1 - _CIA[m['C']]) * (1 - _CIA[m['I']]) * (1 - _CIA[m['A']]))
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * math.pow(iss - 0.02, 15)
    else:
        impact = 6.42 * iss
    pr = (_PR_CHANGED if changed else _PR_UNCHANGED)[m['PR']]
    exploitability = 8.22 * _AV[m['AV']] * _AC[m['AC']] * pr * _UI[m['UI']]
    if impact <= 0:
        return 0.0
    roundup = _roundup_31 if is_31 else _roundup_30
    if changed:
        return roundup(min(1.08 * (impact + exploitability), 10))
    return roundup(min(impact + exploitability, 10))


# ---------------------------------------------------------------------------
# CVSS 4.0 (CVSS-B), ported from FIRST's cvss-v4-calculator
# ---------------------------------------------------------------------------

#: cvss_lookup.js: MacroVector (EQ1..EQ6) -> score of its highest-severity vector.
_LOOKUP = {key: float(score) for key, score in (item.split(':') for item in """
    000000:10 000001:9.9 000010:9.8 000011:9.5 000020:9.5 000021:9.2 000100:10 000101:9.6 000110:9.3 000111:8.7
    000120:9.1 000121:8.1 000200:9.3 000201:9 000210:8.9 000211:8 000220:8.1 000221:6.8 001000:9.8 001001:9.5
    001010:9.5 001011:9.2 001020:9 001021:8.4 001100:9.3 001101:9.2 001110:8.9 001111:8.1 001120:8.1 001121:6.5
    001200:8.8 001201:8 001210:7.8 001211:7 001220:6.9 001221:4.8 002001:9.2 002011:8.2 002021:7.2 002101:7.9
    002111:6.9 002121:5 002201:6.9 002211:5.5 002221:2.7 010000:9.9 010001:9.7 010010:9.5 010011:9.2 010020:9.2
    010021:8.5 010100:9.5 010101:9.1 010110:9 010111:8.3 010120:8.4 010121:7.1 010200:9.2 010201:8.1 010210:8.2
    010211:7.1 010220:7.2 010221:5.3 011000:9.5 011001:9.3 011010:9.2 011011:8.5 011020:8.5 011021:7.3
    011100:9.2 011101:8.2 011110:8 011111:7.2 011120:7 011121:5.9 011200:8.4 011201:7 011210:7.1 011211:5.2
    011220:5 011221:3 012001:8.6 012011:7.5 012021:5.2 012101:7.1 012111:5.2 012121:2.9 012201:6.3 012211:2.9
    012221:1.7 100000:9.8 100001:9.5 100010:9.4 100011:8.7 100020:9.1 100021:8.1 100100:9.4 100101:8.9
    100110:8.6 100111:7.4 100120:7.7 100121:6.4 100200:8.7 100201:7.5 100210:7.4 100211:6.3 100220:6.3
    100221:4.9 101000:9.4 101001:8.9 101010:8.8 101011:7.7 101020:7.6 101021:6.7 101100:8.6 101101:7.6
    101110:7.4 101111:5.8 101120:5.9 101121:5 101200:7.2 101201:5.7 101210:5.7 101211:5.2 101220:5.2 101221:2.5
    102001:8.3 102011:7 102021:5.4 102101:6.5 102111:5.8 102121:2.6 102201:5.3 102211:2.1 102221:1.3 110000:9.5
    110001:9 110010:8.8 110011:7.6 110020:7.6 110021:7 110100:9 110101:7.7 110110:7.5 110111:6.2 110120:6.1
    110121:5.3 110200:7.7 110201:6.6 110210:6.8 110211:5.9 110220:5.2 110221:3 111000:8.9 111001:7.8 111010:7.6
    111011:6.7 111020:6.2 111021:5.8 111100:7.4 111101:5.9 111110:5.7 111111:5.7 111120:4.7 111121:2.3
    111200:6.1 111201:5.2 111210:5.7 111211:2.9 111220:2.4 111221:1.6 112001:7.1 112011:5.9 112021:3 112101:5.8
    112111:2.6 112121:1.5 112201:2.3 112211:1.3 112221:0.6 200000:9.3 200001:8.7 200010:8.6 200011:7.2
    200020:7.5 200021:5.8 200100:8.6 200101:7.4 200110:7.4 200111:6.1 200120:5.6 200121:3.4 200200:7 200201:5.4
    200210:5.2 200211:4 200220:4 200221:2.2 201000:8.5 201001:7.5 201010:7.4 201011:5.5 201020:6.2 201021:5.1
    201100:7.2 201101:5.7 201110:5.5 201111:4.1 201120:4.6 201121:1.9 201200:5.3 201201:3.6 201210:3.4
    201211:1.9 201220:1.9 201221:0.8 202001:6.4 202011:5.1 202021:2 202101:4.7 202111:2.1 202121:1.1 202201:2.4
    202211:0.9 202221:0.4 210000:8.8 210001:7.5 210010:7.3 210011:5.3 210020:6 210021:5 210100:7.3 210101:5.5
    210110:5.9 210111:4 210120:4.1 210121:2 210200:5.4 210201:4.3 210210:4.5 210211:2.2 210220:2 210221:1.1
    211000:7.5 211001:5.5 211010:5.8 211011:4.5 211020:4 211021:2.1 211100:6.1 211101:5.1 211110:4.8 211111:1.8
    211120:2 211121:0.9 211200:4.6 211201:1.8 211210:1.7 211211:0.7 211220:0.8 211221:0.2 212001:5.3 212011:2.4
    212021:1.4 212101:2.4 212111:1.2 212121:0.5 212201:1 212211:0.3 212221:0.1
""".split())}

#: max_composed.js: the highest-severity vectors of each EQ level.
_MAX_COMPOSED = {
    'eq1': {0: ['AV:N/PR:N/UI:N/'], 1: ['AV:A/PR:N/UI:N/', 'AV:N/PR:L/UI:N/', 'AV:N/PR:N/UI:P/'],
            2: ['AV:P/PR:N/UI:N/', 'AV:A/PR:L/UI:P/']},
    'eq2': {0: ['AC:L/AT:N/'], 1: ['AC:H/AT:N/', 'AC:L/AT:P/']},
    'eq3': {
        0: {'0': ['VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/'],
            '1': ['VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/', 'VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/']},
        1: {'0': ['VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/', 'VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/'],
            '1': ['VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/', 'VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/',
                  'VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/', 'VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/',
                  'VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/']},
        2: {'1': ['VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/']},
    },
    'eq4': {0: ['SC:H/SI:S/SA:S/'], 1: ['SC:H/SI:H/SA:H/'], 2: ['SC:L/SI:L/SA:L/']},
    'eq5': {0: ['E:A/'], 1: ['E:P/'], 2: ['E:U/']},
}

#: max_severity.js: severity depth of each EQ level (+1).
_MAX_SEVERITY = {
    'eq1': {0: 1, 1: 4, 2: 5},
    'eq2': {0: 1, 1: 2},
    'eq3eq6': {0: {0: 7, 1: 6}, 1: {0: 8, 1: 8}, 2: {1: 10}},
    'eq4': {0: 6, 1: 5, 2: 4},
}

_LEVELS = {
    'AV': {'N': 0.0, 'A': 0.1, 'L': 0.2, 'P': 0.3}, 'PR': {'N': 0.0, 'L': 0.1, 'H': 0.2},
    'UI': {'N': 0.0, 'P': 0.1, 'A': 0.2}, 'AC': {'L': 0.0, 'H': 0.1}, 'AT': {'N': 0.0, 'P': 0.1},
    'VC': {'H': 0.0, 'L': 0.1, 'N': 0.2}, 'VI': {'H': 0.0, 'L': 0.1, 'N': 0.2}, 'VA': {'H': 0.0, 'L': 0.1, 'N': 0.2},
    'SC': {'H': 0.1, 'L': 0.2, 'N': 0.3}, 'SI': {'S': 0.0, 'H': 0.1, 'L': 0.2, 'N': 0.3},
    'SA': {'S': 0.0, 'H': 0.1, 'L': 0.2, 'N': 0.3},
    'CR': {'H': 0.0, 'M': 0.1, 'L': 0.2}, 'IR': {'H': 0.0, 'M': 0.1, 'L': 0.2}, 'AR': {'H': 0.0, 'M': 0.1, 'L': 0.2},
}
_DISTANCE_ORDER = ('AV', 'PR', 'UI', 'AC', 'AT', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA', 'CR', 'IR', 'AR')


def _macro_vector(m):
    av, pr, ui = m['AV'], m['PR'], m['UI']
    if av == 'N' and pr == 'N' and ui == 'N':
        eq1 = 0
    elif (av == 'N' or pr == 'N' or ui == 'N') and av != 'P':
        eq1 = 1
    else:
        eq1 = 2
    eq2 = 0 if m['AC'] == 'L' and m['AT'] == 'N' else 1
    if m['VC'] == 'H' and m['VI'] == 'H':
        eq3 = 0
    elif m['VC'] == 'H' or m['VI'] == 'H' or m['VA'] == 'H':
        eq3 = 1
    else:
        eq3 = 2
    # EQ4's "MSI:S or MSA:S" cannot hold for base metrics (S is not a base SI/SA value).
    eq4 = 1 if m['SC'] == 'H' or m['SI'] == 'H' or m['SA'] == 'H' else 2
    eq5 = 0  # E:X is scored as E:A
    eq6 = 0 if ((m['CR'] == 'H' and m['VC'] == 'H') or (m['IR'] == 'H' and m['VI'] == 'H')
                or (m['AR'] == 'H' and m['VA'] == 'H')) else 1
    return eq1, eq2, eq3, eq4, eq5, eq6


def _max_vectors(eq1, eq2, eq3, eq4, eq5, eq6):
    """Every composed highest-severity vector of this MacroVector, in the reference's order."""
    for eq1_max in _MAX_COMPOSED['eq1'][eq1]:
        for eq2_max in _MAX_COMPOSED['eq2'][eq2]:
            for eq36_max in _MAX_COMPOSED['eq3'][eq3][str(eq6)]:
                for eq4_max in _MAX_COMPOSED['eq4'][eq4]:
                    for eq5_max in _MAX_COMPOSED['eq5'][eq5]:
                        text = eq1_max + eq2_max + eq36_max + eq4_max + eq5_max
                        yield dict(part.split(':') for part in text.strip('/').split('/'))


def _key(*eqs):
    return ''.join(str(e) for e in eqs)


def _score_v4(base):
    # CVSS-B: threat and environmental metrics at X, which the reference scores
    # as their worst case (E:A, CR/IR/AR:H); modified metrics fall back to base.
    m = dict(base, E='A', CR='H', IR='H', AR='H')
    if all(m[k] == 'N' for k in ('VC', 'VI', 'VA', 'SC', 'SI', 'SA')):
        return 0.0
    eq1, eq2, eq3, eq4, eq5, eq6 = _macro_vector(m)
    value = _LOOKUP[_key(eq1, eq2, eq3, eq4, eq5, eq6)]

    lower_eq1 = _LOOKUP.get(_key(eq1 + 1, eq2, eq3, eq4, eq5, eq6))
    lower_eq2 = _LOOKUP.get(_key(eq1, eq2 + 1, eq3, eq4, eq5, eq6))
    if eq3 == 0 and eq6 == 0:
        left = _LOOKUP.get(_key(eq1, eq2, eq3, eq4, eq5, eq6 + 1))
        right = _LOOKUP.get(_key(eq1, eq2, eq3 + 1, eq4, eq5, eq6))
        # The reference takes left only when `left > right` holds in JavaScript,
        # which a missing (undefined) side never satisfies.
        lower_eq3eq6 = left if left is not None and right is not None and left > right else right
    elif eq3 == 1 and eq6 == 0:
        lower_eq3eq6 = _LOOKUP.get(_key(eq1, eq2, eq3, eq4, eq5, eq6 + 1))
    elif eq6 == 1 and eq3 in (0, 1):
        lower_eq3eq6 = _LOOKUP.get(_key(eq1, eq2, eq3 + 1, eq4, eq5, eq6))
    else:
        lower_eq3eq6 = _LOOKUP.get(_key(eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1))
    lower_eq4 = _LOOKUP.get(_key(eq1, eq2, eq3, eq4 + 1, eq5, eq6))
    lower_eq5 = _LOOKUP.get(_key(eq1, eq2, eq3, eq4, eq5 + 1, eq6))

    # The first highest-severity vector the scored one does not exceed on any
    # metric; if none qualifies, the reference keeps the last one it tried.
    distances = {}
    for top in _max_vectors(eq1, eq2, eq3, eq4, eq5, eq6):
        distances = {k: _LEVELS[k][m[k]] - _LEVELS[k][top[k]] for k in _DISTANCE_ORDER}
        if all(d >= 0 for d in distances.values()):
            break

    d = distances
    current = {
        'eq1': d['AV'] + d['PR'] + d['UI'],
        'eq2': d['AC'] + d['AT'],
        'eq3eq6': d['VC'] + d['VI'] + d['VA'] + d['CR'] + d['IR'] + d['AR'],
        'eq4': d['SC'] + d['SI'] + d['SA'],
    }
    step = 0.1
    depth = {
        'eq1': _MAX_SEVERITY['eq1'][eq1] * step,
        'eq2': _MAX_SEVERITY['eq2'][eq2] * step,
        'eq3eq6': _MAX_SEVERITY['eq3eq6'][eq3][eq6] * step,
        'eq4': _MAX_SEVERITY['eq4'][eq4] * step,
    }
    lowers = (('eq1', lower_eq1), ('eq2', lower_eq2), ('eq3eq6', lower_eq3eq6), ('eq4', lower_eq4))
    normalized, existing = 0.0, 0
    for name, lower in lowers:
        if lower is not None:
            existing += 1
            normalized += (value - lower) * (current[name] / depth[name])
    if lower_eq5 is not None:
        existing += 1  # EQ5's proportion is always 0
    mean_distance = normalized / existing if existing else 0
    value -= mean_distance
    value = min(max(value, 0.0), 10.0)
    return math.floor(value * 10 + 0.5) / 10
