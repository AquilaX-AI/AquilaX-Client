"""Per-scan security policy options of the scan and ci-scan commands.

They become the scan request's policy_overrides: path patterns to leave out and scanners to turn on or
off, for that one scan, on top of the group's security policy.
"""
import json

SCANNERS = (
    "compliance", "secret", "pii", "sast", "sca", "container", "iac",
    "api", "malware", "vibe", "securitron", "dast", "code_quality", "logic",
)

ALIASES = {
    "secrets": "secret",
    "containers": "container",
    "ai_code": "vibe",
    "codequality": "code_quality",
    "business_logic": "logic",
    "pii_scanner": "pii",
    "secret_scanner": "secret",
    "iac_scanner": "iac",
    "sast_scanner": "sast",
    "sca_scanner": "sca",
    "container_scanner": "container",
    "image_scanner": "container",
}

# Listed in older versions of the CLI but not a scanner of its own.
RETIRED = {"cicd_scanner"}


class PolicyError(ValueError):
    pass


def split_values(values):
    out = []
    for value in values or []:
        for part in str(value).split(","):
            part = part.strip()
            if part:
                out.append(part)
    return out


def scanner_name(name):
    key = name.strip().lower().replace("-", "_")
    key = ALIASES.get(key, key)
    if key in SCANNERS:
        return key
    raise PolicyError(f"Unknown scanner '{name}'. Use one of: {', '.join(SCANNERS)}")


def load_policy_file(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except OSError as e:
        raise PolicyError(f"Can't read the policy file {path}: {e.strerror}")
    except json.JSONDecodeError as e:
        raise PolicyError(f"The policy file {path} is not valid JSON: {e.msg} (line {e.lineno})")
    if not isinstance(data, dict):
        raise PolicyError('The policy file must hold a JSON object with "ignore" and/or "scanners"')
    unknown = sorted(set(data) - {"ignore", "scanners"})
    if unknown:
        raise PolicyError(f'The policy file can only set "ignore" and "scanners" (found: {", ".join(unknown)})')

    ignore = data.get("ignore", [])
    if not isinstance(ignore, list) or not all(isinstance(p, str) for p in ignore):
        raise PolicyError('"ignore" in the policy file must be a list of path patterns')

    scanners = data.get("scanners", {})
    if isinstance(scanners, dict):
        items = list(scanners.items())
    elif isinstance(scanners, list) and all(isinstance(entry, dict) for entry in scanners):
        # The group policy's own shape: [{"sast": true}, {"dast": false}]
        items = [item for entry in scanners for item in entry.items()]
    else:
        raise PolicyError('"scanners" in the policy file must be an object such as {"sast": true, "dast": false}')
    switches = {}
    for name, on in items:
        if not isinstance(on, bool):
            raise PolicyError(f'"{name}" in the policy file must be true or false')
        switches[scanner_name(name)] = on
    return ignore, switches


def build_policy_overrides(exclude=None, only=None, enable=None, disable=None, policy_file=None, warn=print):
    """Returns the policy_overrides for a scan request, or None when the options change nothing.

    The policy file comes first, then --scanners (only these scanners run), then --enable-scanner and
    --disable-scanner, and --exclude patterns are added to the file's.
    """
    ignore, switches = load_policy_file(policy_file) if policy_file else ([], {})
    ignore = list(ignore) + split_values(exclude)

    only_names = split_values(only)
    if only_names:
        chosen = set()
        for name in only_names:
            if name.strip().lower() in RETIRED:
                warn(f"Note: '{name}' is not a separate scanner any more and was left out.")
                continue
            chosen.add(scanner_name(name))
        if not chosen:
            raise PolicyError("--scanners needs at least one scanner")
        switches = {name: name in chosen for name in SCANNERS}

    for name in split_values(enable):
        switches[scanner_name(name)] = True
    for name in split_values(disable):
        switches[scanner_name(name)] = False

    patterns = []
    for pattern in ignore:
        pattern = pattern.strip()
        if pattern and pattern not in patterns:
            patterns.append(pattern)

    overrides = {}
    if patterns:
        overrides["ignore"] = patterns
    if switches:
        overrides["scanners"] = switches
    return overrides or None


def describe_policy_overrides(overrides):
    lines = []
    switches = overrides.get("scanners", {})
    on = [name for name in SCANNERS if switches.get(name) is True]
    off = [name for name in SCANNERS if switches.get(name) is False]
    if len(switches) == len(SCANNERS):
        lines.append(f"Only these scanners run in this scan: {', '.join(on) or 'none'}")
    else:
        if on:
            lines.append(f"Scanners on for this scan: {', '.join(on)}")
        if off:
            lines.append(f"Scanners off for this scan: {', '.join(off)}")
    if overrides.get("ignore"):
        lines.append(f"Excluded from this scan: {', '.join(overrides['ignore'])}")
    return lines
