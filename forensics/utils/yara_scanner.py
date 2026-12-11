"""YARA scanning utilities."""

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False

def compile_rule(rule_content: str):
    """Compile a YARA rule. Returns None if yara not available."""
    if not YARA_AVAILABLE:
        return None
    try:
        return yara.compile(source=rule_content)
    except Exception as e:
        print(f'YARA compile error: {e}')
        return None

def _iter_rules(rules):
    if rules is None:
        return []
    if isinstance(rules, (list, tuple)):
        return [r for r in rules if r is not None]
    return [rules]

def _match_to_dict(match):
    strings = []
    for s in match.strings:
        strings.append({
            'identifier': s.identifier,
            'offset': s.instances[0].offset if s.instances else 0,
            'matched_data': s.instances[0].matched_data[:64].hex() if s.instances else '',
        })
    return {'rule': match.rule, 'tags': list(match.tags), 'strings': strings}

def scan_data(data: bytes, rules) -> list:
    """Scan bytes with compiled YARA rules. Accepts one Rules object or a list."""
    if not YARA_AVAILABLE or rules is None:
        return []
    matches = []
    for r in _iter_rules(rules):
        try:
            for match in r.match(data=data):
                matches.append(_match_to_dict(match))
        except Exception as e:
            print(f'YARA scan_data error: {e}')
    return matches

def scan_file(file_path: str, rules) -> list:
    """Scan a file with compiled YARA rules. Accepts one Rules object or a list."""
    if not YARA_AVAILABLE or rules is None:
        return []
    matches = []
    for r in _iter_rules(rules):
        try:
            for match in r.match(filepath=file_path):
                matches.append(_match_to_dict(match))
        except Exception as e:
            print(f'YARA scan_file error: {e}')
    return matches
