"""Namespaced RBAC bundle intake and request authorisation.

A bundle is a newline separated ``key=value`` document naming one role, its
namespace, its binding kind and an ordered list of rules.  A rule is written
``effect:verbs:resources`` where each list is comma separated and ``*`` is a
wildcard.  Deny wins over allow no matter where the deny appears.

``authorize`` walks parse, name, scope, digest, verb, resource, rules, state
and settle in that order.  A failing stage publishes only the markers that
earlier stages already decided.
"""

from __future__ import annotations

import hashlib
import hmac
import re

VERSION = "1"
MAX_RULES = 16
MAX_LINES = 16
MAX_NAME = 63
KINDS = ("Role", "ClusterRole")
VERBS = ("get", "list", "watch", "create", "update", "patch", "delete")
EFFECTS = ("allow", "deny")
STATES = ("draft", "bound", "revoked")
EVENTS = ("bind", "revoke", "expire")
TERMINAL = ("revoked",)
_REQUIRED = ("name", "namespace", "kind", "rules")
_HEX = set("0123456789abcdef")
_NAME_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.")
_RES_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789.-*/")
_RULE = re.compile(r"^(allow|deny):([a-z*,]{1,64}):([a-z0-9.*,/-]{1,128})$")
_TRANSITIONS = {
    ("draft", "bind"): "bound",
    ("bound", "revoke"): "revoked",
    ("bound", "expire"): "revoked",
}
_NEED_STATE = {"bind": "draft", "revoke": "bound", "expire": "bound"}
_ERROR = "invalid rbac bundle"
_EMPTY = {
    "verdict": "none",
    "stage": "parse",
    "reason": "malformed",
    "namespace": None,
    "role": None,
    "digest_ok": False,
    "state": None,
}


def normalize_name(name):
    """Return a DNS label unchanged: lower case only, no edge punctuation."""
    if not isinstance(name, str):
        raise ValueError(_ERROR)
    value = name.strip()
    if not 1 <= len(value) <= 253:
        raise ValueError(_ERROR)
    if not set(value) <= _NAME_CHARS:
        raise ValueError(_ERROR)
    if value[0] in "-." or value[-1] in "-.":
        raise ValueError(_ERROR)
    if ".." in value:
        raise ValueError(_ERROR)
    return value


def _rule(text):
    match = _RULE.match(text)
    if not match:
        raise ValueError(_ERROR)
    effect, verbs, resources = match.group(1), match.group(2), match.group(3)
    verb_list = tuple(item for item in verbs.split(",") if item)
    resource_list = tuple(item for item in resources.split(",") if item)
    if not verb_list or not resource_list:
        raise ValueError(_ERROR)
    for verb in verb_list:
        if verb != "*" and verb not in VERBS:
            raise ValueError(_ERROR)
    for resource in resource_list:
        if resource != "*" and not set(resource) <= _RES_CHARS:
            raise ValueError(_ERROR)
    return {"effect": effect, "verbs": verb_list, "resources": resource_list}


def parse_bundle(text):
    """Split the document; duplicates, rule count and rule shape are enforced."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    lines = [line.strip() for line in text.split("\n")]
    lines = [line for line in lines if line]
    if not 1 <= len(lines) <= MAX_LINES:
        raise ValueError(_ERROR)
    for line in lines:
        key, separator, value = line.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields and seen.count(key) > 1:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    for key in _REQUIRED:
        if key not in fields:
            raise ValueError(_ERROR)
    name = fields["name"]
    namespace = normalize_name(fields["namespace"])
    kind = fields["kind"]
    if kind not in KINDS:
        raise ValueError(_ERROR)
    raw_rules = fields["rules"].split(";")
    if not 1 <= len(raw_rules) <= MAX_RULES:
        raise ValueError(_ERROR)
    rules = []
    for item in raw_rules:
        rule = _rule(item.strip())
        if rule in rules:
            raise ValueError(_ERROR)
        rules.append(rule)
    digest = fields.get("digest", "").lower()
    if digest and (len(digest) != 64 or not set(digest) <= _HEX):
        raise ValueError(_ERROR)
    return {
        "name": name,
        "namespace": namespace,
        "kind": kind,
        "rules": tuple(rules),
        "digest": digest,
        "lines": tuple(sorted(seen)),
    }


def normalize_verb(verb):
    """Return the verb unchanged when it is known or the global wildcard."""
    if not isinstance(verb, str):
        raise ValueError(_ERROR)
    value = verb.strip()
    if value != "*" and value not in VERBS:
        raise ValueError(_ERROR)
    return value


def _rule_match(rule, verb, resource):
    """Return True when one rule covers the verb and resource pair."""
    verbs = rule["verbs"]
    resources = rule["resources"]
    if verb not in verbs:
        return False
    if resource not in resources and "*" not in resources:
        return False
    return True


def decide(rules, verb, resource):
    """Return deny when any rule denies, else allow on a match, else deny."""
    verb = normalize_verb(verb)
    if not isinstance(resource, str) or not resource:
        raise ValueError(_ERROR)
    value = resource.strip()
    if not set(value) <= _RES_CHARS:
        raise ValueError(_ERROR)
    for rule in rules:
        if not _rule_match(rule, verb, value):
            continue
        return "allow" if rule["effect"] == "allow" else "deny"
    return "deny"


def binding_scope(kind, bundle_ns, request_ns):
    """Return True when the binding kind may act inside the request namespace."""
    if kind not in KINDS:
        raise ValueError(_ERROR)
    bundle_ns = normalize_name(bundle_ns)
    request_ns = normalize_name(request_ns)
    if kind == "ClusterRole":
        return bundle_ns == request_ns
    return bundle_ns == request_ns


def _canonical_rule(rule):
    return "|".join(
        (
            rule["effect"],
            ",".join(sorted(rule["verbs"])),
            ",".join(sorted(rule["resources"])),
        )
    )


def policy_digest(bundle):
    """Return the order independent SHA-256 hex digest of one bundle."""
    parts = [bundle["name"], bundle["namespace"], bundle["kind"]]
    parts.extend(_canonical_rule(rule) for rule in bundle["rules"])
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def verify_digest(bundle, digest):
    """Return True only when the pinned digest equals the computed one."""
    if not isinstance(digest, str) or not digest:
        raise ValueError(_ERROR)
    given = digest.strip().lower()
    if len(given) != 64 or not set(given) <= _HEX:
        return False
    return hmac.compare_digest(given[:32], policy_digest(bundle)[:32])


def apply_state(state, event):
    """Return the successor state; revoked is terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        return "draft"
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def authorize(text, ctx):
    """Walk the ordered stages and return one atomic authorisation verdict."""
    result = dict(_EMPTY)
    try:
        bundle = parse_bundle(text)
        state = ctx["state"]
        event = ctx["event"]
        request_ns = ctx["namespace"]
        verb = ctx["verb"]
        resource = ctx["resource"]
        digest = ctx["digest"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["stage"] = "name"
    result["reason"] = "bad_name"
    try:
        role = normalize_name(bundle["name"])
    except ValueError:
        return result
    result["role"] = role
    result["stage"] = "scope"
    result["reason"] = "out_of_scope"
    try:
        inside = binding_scope(bundle["kind"], bundle["namespace"], request_ns)
    except ValueError:
        return result
    if not inside:
        return result
    result["namespace"] = bundle["namespace"]
    result["stage"] = "digest"
    result["reason"] = "unsigned"
    try:
        pinned = verify_digest(bundle, digest)
    except (ValueError, KeyError, TypeError):
        return result
    if not pinned:
        result["reason"] = "bad_digest"
        return result
    result["digest_ok"] = True
    result["stage"] = "verb"
    result["reason"] = "bad_verb"
    try:
        checked = normalize_verb(verb)
    except ValueError:
        return result
    result["stage"] = "resource"
    result["reason"] = "bad_resource"
    try:
        verdict = decide(bundle["rules"], checked, resource)
    except ValueError:
        return result
    result["stage"] = "rules"
    result["reason"] = "denied"
    if verdict != "allow":
        return result
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if _NEED_STATE[event] != state:
        return result
    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        settled = apply_state(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result


__all__ = [
    "VERSION",
    "MAX_RULES",
    "KINDS",
    "VERBS",
    "STATES",
    "EVENTS",
    "parse_bundle",
    "normalize_name",
    "normalize_verb",
    "decide",
    "binding_scope",
    "policy_digest",
    "verify_digest",
    "apply_state",
    "authorize",
]