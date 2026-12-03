"""Public smoke tests for RBAC bundle intake and authorisation."""

from __future__ import annotations

import hashlib

import pytest

from rbac import (
    apply_state,
    authorize,
    binding_scope,
    decide,
    normalize_name,
    normalize_verb,
    parse_bundle,
    policy_digest,
    verify_digest,
)

RULES = (
    ("allow", ("get", "list"), ("pods", "deployments.apps")),
    ("deny", ("delete",), ("pods",)),
)


def digest_for(name="ci-deployer", ns="build", kind="ClusterRole", rules=RULES):
    canon = []
    for effect, verbs, resources in rules:
        canon.append("|".join([effect, ",".join(sorted(verbs)), ",".join(sorted(resources))]))
    parts = [name, ns, kind] + sorted(canon)
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def bundle(name="ci-deployer", ns="build", kind="ClusterRole", rules=RULES, digest=None, tail=""):
    body = "\n".join(
        [
            "name=" + name,
            "namespace=" + ns,
            "kind=" + kind,
            "rules=" + ";".join(
                "%s:%s:%s" % (effect, ",".join(verbs), ",".join(resources))
                for effect, verbs, resources in rules
            ),
        ]
    )
    if digest is None:
        digest = digest_for(name, ns, kind, rules)
    return body + "\ndigest=" + digest + tail


CTX = {"verb": "get", "resource": "pods", "namespace": "prod",
       "state": "draft", "event": "bind"}


def test_bundle_structure_and_rule_limits() -> None:
    parsed = parse_bundle(bundle())
    assert (parsed["name"], parsed["namespace"], parsed["kind"]) == (
        "ci-deployer", "build", "ClusterRole")
    assert parsed["rules"][0]["verbs"] == ("get", "list")
    assert len(parsed["digest"]) == 64
    with pytest.raises(ValueError):
        parse_bundle(bundle() + "\nkind=Role")
    with pytest.raises(ValueError):
        parse_bundle(bundle(kind="ClusterAdmin"))
    with pytest.raises(ValueError):
        parse_bundle(bundle(rules=[("allow", ("get",), ("r%d" % i,)) for i in range(13)]))
    with pytest.raises(ValueError):
        parse_bundle(bundle(rules=(("allow", ("fly",), ("pods",)),)))
    with pytest.raises(ValueError):
        parse_bundle(bundle().replace("digest=", "digest=zz"))


def test_names_are_lower_case_labels() -> None:
    assert normalize_name("web-frontend") == "web-frontend"
    assert normalize_name("a.b") == "a.b"
    for bad in ("-lead", "trail.", "UPPER", "a..b", "a" * 64, "with_underscore"):
        with pytest.raises(ValueError):
            normalize_name(bad)


def test_deny_wins_and_wildcards_cover() -> None:
    allow = {"effect": "allow", "verbs": ("get",), "resources": ("pods",)}
    deny = {"effect": "deny", "verbs": ("*",), "resources": ("pods",)}
    assert decide((allow, deny), "get", "pods") == "deny"
    assert decide((deny, allow), "get", "pods") == "deny"
    assert decide((allow,), "list", "pods") == "deny"
    assert decide((allow,), "get", "secrets") == "deny"
    wild = {"effect": "allow", "verbs": ("*",), "resources": ("configmaps",)}
    assert decide((wild,), "patch", "configmaps") == "allow"
    with pytest.raises(ValueError):
        decide((allow,), "frobnicate", "pods")
    assert normalize_verb("*") == "*"
    assert binding_scope("Role", "build", "build") is True
    assert binding_scope("Role", "build", "prod") is False


def test_digest_is_order_independent_and_pinned() -> None:
    first = parse_bundle(bundle(rules=RULES))
    second = parse_bundle(bundle(rules=tuple(reversed(RULES))))
    assert policy_digest(first) == policy_digest(second)
    assert verify_digest(first, first["digest"]) is True
    assert verify_digest(first, first["digest"].upper()) is True
    flipped = first["digest"][:-1] + ("0" if first["digest"][-1] != "0" else "1")
    assert verify_digest(first, flipped) is False
    with pytest.raises(ValueError):
        verify_digest(first, "")


def test_authorize_walks_scope_digest_rules_and_state() -> None:
    text = bundle()
    ctx = dict(CTX, digest=digest_for())
    assert authorize(text, ctx) == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "namespace": "build",
        "role": "ci-deployer",
        "digest_ok": True,
        "state": "bound",
    }
    denied = authorize(text, dict(ctx, verb="delete"))
    assert (denied["stage"], denied["reason"], denied["state"]) == ("rules", "denied", "draft")
    assert apply_state("bound", "expire") == "revoked"
    with pytest.raises(ValueError):
        apply_state("revoked", "bind")