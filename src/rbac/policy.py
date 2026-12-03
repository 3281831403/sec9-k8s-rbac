"""Namespaced RBAC bundle intake and request authorisation.

A bundle is a newline separated ``key=value`` document naming one role, its
namespace, its binding kind and a ``;`` separated list of rules.  A rule is
written ``effect:verbs:resources`` where each list is comma separated and
``*`` is a wildcard.  Deny wins over allow no matter where the deny appears.

``authorize`` walks parse, name, scope, digest, verb, resource, rules, state
and settle in that order.  A failing stage publishes only the markers that
earlier stages already decided.
"""

from __future__ import annotations

import hashlib
import hmac

VERSION = "1"
MAX_RULES = 12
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
_NAME_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789.-")
_RES_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789.-*/")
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
    if not 1 <= len(value) <= MAX_NAME:
        raise ValueError(_ERROR)
    if not set(value) <= _NAME_CHARS:
        raise ValueError(_ERROR)
    if value[0] in "-." or value[-1] in "-.":
        raise ValueError(_ERROR)
    if ".." in value:
        raise ValueError(_ERROR)
    return value


def _split_rule(text):
    """Split one rule into its three non-empty colon separated segments."""
    parts = text.split(":")
    if len(parts) != 3:
        raise ValueError(_ERROR)
    effect, verbs, resources = parts
    if not effect or not verbs or not resources:
        raise ValueError(_ERROR)
    verb_items = verbs.split(",")
    resource_items = resources.split(",")
    if any(not item for item in verb_items) or any(not item for item in resource_items):
        raise ValueError(_ERROR)
    return effect, tuple(verb_items), tuple(resource_items)


def _parse_rules_value(value):
    """Split the ``;`` separated rule list into raw structural triples."""
    if not isinstance(value, str) or not value:
        raise ValueError(_ERROR)
    triples = []
    for item in value.split(";"):
        triples.append(_split_rule(item.strip()))
    return tuple(triples)


def _validate_rules(triples):
    """Check counts, effect/verb/resource values and exact duplicates."""
    if not 1 <= len(triples) <= MAX_RULES:
        raise ValueError(_ERROR)
    rules = []
    exact = []
    for effect, verb_items, resource_items in triples:
        if effect not in EFFECTS:
            raise ValueError(_ERROR)
        for verb in verb_items:
            if verb != "*" and verb not in VERBS:
                raise ValueError(_ERROR)
        for resource in resource_items:
            if not set(resource) <= _RES_CHARS:
                raise ValueError(_ERROR)
        if (effect, verb_items, resource_items) in exact:
            raise ValueError(_ERROR)
        exact.append((effect, verb_items, resource_items))
        rules.append(
            {"effect": effect, "verbs": verb_items, "resources": resource_items}
        )
    return tuple(rules)


def _parse_document(text):
    """Split key/value lines; duplicate keys, line count and required keys."""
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
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    for key in _REQUIRED:
        if key not in fields:
            raise ValueError(_ERROR)
    if "digest" in fields and not _digest_is_wellformed(fields["digest"]):
        raise ValueError(_ERROR)
    return fields, tuple(sorted(seen))


def _digest_is_wellformed(digest):
    value = digest.lower()
    return len(value) == 64 and set(value) <= _HEX


def parse_bundle(text):
    """Fully validate one document and return its normalised representation."""
    fields, seen = _parse_document(text)
    name = normalize_name(fields["name"])
    namespace = normalize_name(fields["namespace"])
    kind = fields["kind"]
    if kind not in KINDS:
        raise ValueError(_ERROR)
    rules = _validate_rules(_parse_rules_value(fields["rules"]))
    digest = fields.get("digest", "").lower()
    return {
        "name": name,
        "namespace": namespace,
        "kind": kind,
        "rules": rules,
        "digest": digest,
        "lines": seen,
    }


def normalize_verb(verb):
    """Return the verb unchanged when it is known or the global wildcard."""
    if not isinstance(verb, str):
        raise ValueError(_ERROR)
    value = verb.strip()
    if value != "*" and value not in VERBS:
        raise ValueError(_ERROR)
    return value


def normalize_resource(resource):
    """Return a lower case resource token, rejecting foreign characters."""
    if not isinstance(resource, str):
        raise ValueError(_ERROR)
    value = resource.strip()
    if not value or not set(value) <= _RES_CHARS:
        raise ValueError(_ERROR)
    return value


def _rule_match(rule, verb, resource):
    """Return True when one rule covers the verb and resource pair."""
    verbs = rule["verbs"]
    resources = rule["resources"]
    if "*" not in verbs and verb not in verbs:
        return False
    if resource not in resources and "*" not in resources:
        return False
    return True


def decide(rules, verb, resource):
    """Return deny when any rule denies, else allow on a match, else deny."""
    verb = normalize_verb(verb)
    value = normalize_resource(resource)
    allowed = False
    for rule in rules:
        if not _rule_match(rule, verb, value):
            continue
        if rule["effect"] == "deny":
            return "deny"
        allowed = True
    return "allow" if allowed else "deny"


def binding_scope(kind, bundle_ns, request_ns):
    """Return True when the binding kind may act inside the request namespace."""
    if kind not in KINDS:
        raise ValueError(_ERROR)
    bundle_ns = normalize_name(bundle_ns)
    request_ns = normalize_name(request_ns)
    if kind == "ClusterRole":
        return True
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
    parts.extend(sorted(_canonical_rule(rule) for rule in bundle["rules"]))
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def verify_digest(bundle, digest):
    """Return True only when the pinned digest equals the computed one."""
    if not isinstance(digest, str) or not digest:
        raise ValueError(_ERROR)
    given = digest.strip().lower()
    if len(given) != 64 or not set(given) <= _HEX:
        return False
    return hmac.compare_digest(given, policy_digest(bundle))


def apply_state(state, event):
    """Return the successor state; revoked is terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def _rule_bundle(role, namespace, kind, triples):
    return {
        "name": role,
        "namespace": namespace,
        "kind": kind,
        "rules": tuple(
            {"effect": effect, "verbs": verbs, "resources": resources}
            for effect, verbs, resources in triples
        ),
    }


def _ctx(ctx, key):
    if not isinstance(ctx, dict) or key not in ctx:
        raise ValueError(_ERROR)
    return ctx[key]


def authorize(text, ctx):
    """Walk the ordered stages and return one atomic authorisation verdict."""
    result = dict(_EMPTY)
    try:
        fields, _ = _parse_document(text)
        triples = _parse_rules_value(fields["rules"])
        state = _ctx(ctx, "state")
        event = _ctx(ctx, "event")
    except (ValueError, KeyError, TypeError):
        return result
    result["state"] = state
    result["stage"] = "name"
    result["reason"] = "bad_name"
    try:
        role = normalize_name(fields["name"])
    except ValueError:
        return result
    result["role"] = role
    result["stage"] = "scope"
    result["reason"] = "out_of_scope"
    try:
        request_ns = normalize_name(_ctx(ctx, "namespace"))
        namespace = normalize_name(fields["namespace"])
        inside = binding_scope(fields["kind"], namespace, request_ns)
    except ValueError:
        return result
    if not inside:
        return result
    result["namespace"] = namespace
    result["stage"] = "digest"
    result["reason"] = "unsigned"
    try:
        digest = _ctx(ctx, "digest")
        pinned = verify_digest(
            _rule_bundle(role, namespace, fields["kind"], triples), digest
        )
    except (ValueError, KeyError, TypeError):
        return result
    if not pinned:
        result["reason"] = "bad_digest"
        return result
    result["digest_ok"] = True
    result["stage"] = "verb"
    result["reason"] = "bad_verb"
    try:
        checked = normalize_verb(_ctx(ctx, "verb"))
    except ValueError:
        return result
    result["stage"] = "resource"
    result["reason"] = "bad_resource"
    try:
        checked_resource = normalize_resource(_ctx(ctx, "resource"))
    except ValueError:
        return result
    result["stage"] = "rules"
    result["reason"] = "bad_rules"
    try:
        rules = _validate_rules(triples)
    except ValueError:
        return result
    if decide(rules, checked, checked_resource) != "allow":
        result["reason"] = "denied"
        return result
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if state not in STATES or event not in EVENTS:
        result["reason"] = "bad_state"
        return result
    if _NEED_STATE[event] != state:
        return result
    result["stage"] = "settle"
    result["reason"] = "bad_transition"
    try:
        settled = apply_state(state, event)
    except ValueError:
        return result
    result["state"] = settled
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
