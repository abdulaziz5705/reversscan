"""
The declarative rule-pack schema.

Why a schema at all: the four hand-written engines each encode their rules in
Python, which is right where a rule needs real analysis (a backward slice, a
reachability query). Most *pattern* rules need nothing of the kind — they are
"this API is called with this constant, in code that does not also do X" — and
expressing those in Python means a hundred near-identical functions nobody can
review in one sitting. As data, the whole pack is readable in one file, a
supervisor can check it against the standard it cites, and adding a rule touches
no engine code.

What the schema deliberately does *not* allow: arbitrary expressions, embedded
code, or a regular expression against the whole DEX. A rule is a boolean tree
over a fixed set of leaves, which is what keeps evaluation bounded and keeps a
rule pack from becoming a scripting language with no sandbox.

Validation is strict (`extra="forbid"`): a typo in a key is an error at load
time, not a rule that silently never fires.
"""
from __future__ import annotations

import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
CONFIDENCES = ("HIGH", "MEDIUM", "LOW")
SCOPES = ("method", "class", "app")

RULE_ID = re.compile(r"\A[A-Z][A-Z0-9]{0,3}[0-9]{2}_[A-Z0-9_]{3,40}\Z")
CLASS_DESCRIPTOR = re.compile(r"\A\[*L[\w$/]+;\Z")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ArgConstraint(Strict):
    """
    A constraint on one argument of a call.

    `index` counts the method's own parameters, from zero: the receiver is not an
    argument, so `setJavaScriptEnabled(true)` constrains index 0. Values are
    resolved with the same backward slicer E4 uses, so a constant that arrives
    through `String.getBytes()` is still a constant, and a value that arrives
    from a method call is reported as unresolved rather than guessed at.
    """

    index: int = Field(ge=0, le=15)
    #: Exactly one of these three.
    is_: bool | None = Field(default=None, alias="is")
    equals: str | int | None = None
    matches: str | None = None

    model_config = ConfigDict(extra="forbid", populate_by_name=True, str_strip_whitespace=True)

    @model_validator(mode="after")
    def _one_test(self):
        given = [self.is_ is not None, self.equals is not None, self.matches is not None]
        if sum(given) != 1:
            raise ValueError("an arg constraint needs exactly one of: is, equals, matches")
        return self

    @field_validator("matches")
    @classmethod
    def _valid_regex(cls, value: str | None) -> str | None:
        if value is not None:
            re.compile(value)          # raises on an invalid pattern, at load time
        return value


class CallLeaf(Strict):
    """An invocation of a method, optionally with a constrained argument."""

    kind: Literal["call"] = "call"
    class_: str = Field(alias="class")
    method: str
    arg: ArgConstraint | None = None

    model_config = ConfigDict(extra="forbid", populate_by_name=True, str_strip_whitespace=True)

    @field_validator("class_")
    @classmethod
    def _descriptor(cls, value: str) -> str:
        if not CLASS_DESCRIPTOR.match(value):
            raise ValueError(f"not a Dalvik class descriptor: {value!r} (expected e.g. Landroid/webkit/WebView;)")
        return value


class StringLeaf(Strict):
    """A string literal in the code, matched by regular expression."""

    kind: Literal["string"] = "string"
    matches: str
    min_length: int = Field(default=0, ge=0, le=4096)

    @field_validator("matches")
    @classmethod
    def _valid_regex(cls, value: str) -> str:
        re.compile(value)
        return value


class ImplementsLeaf(Strict):
    """A class implementing an interface (class or app scope)."""

    kind: Literal["implements"] = "implements"
    interface: str

    @field_validator("interface")
    @classmethod
    def _descriptor(cls, value: str) -> str:
        if not CLASS_DESCRIPTOR.match(value):
            raise ValueError(f"not a Dalvik class descriptor: {value!r}")
        return value


class ExtendsLeaf(Strict):
    """A class extending a superclass (class or app scope)."""

    kind: Literal["extends"] = "extends"
    superclass: str

    @field_validator("superclass")
    @classmethod
    def _descriptor(cls, value: str) -> str:
        if not CLASS_DESCRIPTOR.match(value):
            raise ValueError(f"not a Dalvik class descriptor: {value!r}")
        return value


class EmptyOverrideLeaf(Strict):
    """
    A method that is overridden with a body that does nothing.

    The shape of a defeated security callback: `onReceivedSslError` whose body is
    `proceed()`, or a validation method whose body is a bare return. Only
    meaningful at class scope.
    """

    kind: Literal["empty_override"] = "empty_override"
    method: str
    #: Instructions other than a bare return that still count as "does nothing
    #: useful" — e.g. a WebView error handler whose only act is to proceed.
    allow_calls: list[str] = Field(default_factory=list, max_length=8)


Leaf = Annotated[
    CallLeaf | StringLeaf | ImplementsLeaf | ExtendsLeaf | EmptyOverrideLeaf,
    Field(discriminator="kind"),
]


class Predicate(Strict):
    """
    A boolean node: exactly one of `all`, `any`, `none` or a leaf.

    `none` rather than `not` because the operand is a list, and because `not` is
    a Python keyword that would need escaping in every consumer.
    """

    all: list[Predicate] | None = Field(default=None, max_length=12)
    any: list[Predicate] | None = Field(default=None, max_length=12)
    none: list[Predicate] | None = Field(default=None, max_length=12)
    leaf: Leaf | None = None

    @model_validator(mode="before")
    @classmethod
    def _accept_bare_leaf(cls, data: Any) -> Any:
        """
        Let the YAML write a leaf inline instead of nesting it under `leaf:`.

        `- call: {...}` reads far better than `- leaf: {kind: call, ...}`, and the
        rule packs are meant to be read.
        """
        if not isinstance(data, dict):
            return data
        shorthand = {"call": "call", "string": "string", "implements": "implements",
                     "extends": "extends", "empty_override": "empty_override"}
        for key, kind in shorthand.items():
            if key in data and key not in {"all", "any", "none"}:
                body = data.pop(key)
                if isinstance(body, dict):
                    data["leaf"] = {**body, "kind": kind}
                elif isinstance(body, str):
                    # `string: "foo"` and `implements: Lx;` shorthands.
                    field = {"string": "matches", "implements": "interface",
                             "extends": "superclass", "empty_override": "method"}[kind]
                    data["leaf"] = {field: body, "kind": kind}
                break
        return data

    @model_validator(mode="after")
    def _exactly_one(self):
        given = [self.all is not None, self.any is not None,
                 self.none is not None, self.leaf is not None]
        if sum(given) != 1:
            raise ValueError("a predicate needs exactly one of: all, any, none, or a leaf")
        for group in (self.all, self.any, self.none):
            if group is not None and not group:
                raise ValueError("a boolean group cannot be empty")
        return self

    def leaves(self) -> list[Leaf]:
        """Every leaf in the tree, including the negated ones."""
        if self.leaf is not None:
            return [self.leaf]
        out: list[Leaf] = []
        for group in (self.all, self.any, self.none):
            for node in group or ():
                out.extend(node.leaves())
        return out

    def positive_leaves(self) -> list[Leaf]:
        """
        The leaves that can supply evidence.

        A negated leaf never can: "this method does not call X" has no location,
        and a finding whose evidence is an absence is a finding nobody can check.
        """
        if self.leaf is not None:
            return [self.leaf]
        out: list[Leaf] = []
        for group in (self.all, self.any):
            for node in group or ():
                out.extend(node.positive_leaves())
        return out


class Rule(Strict):
    id: str
    title: str = Field(min_length=4, max_length=160)
    description: str = Field(min_length=10, max_length=2000)
    remediation: str = Field(min_length=10, max_length=2000)
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    confidence: Literal["HIGH", "MEDIUM", "LOW"] = "MEDIUM"
    scope: Literal["method", "class", "app"] = "method"
    masvs: list[str] = Field(default_factory=list, max_length=6)
    maswe: list[str] = Field(default_factory=list, max_length=6)
    cwe: list[int] = Field(default_factory=list, max_length=6)
    mastg: list[str] = Field(default_factory=list, max_length=6)
    references: list[str] = Field(default_factory=list, max_length=4)
    #: The user-information category this rule concerns, when it concerns one.
    data_category: str = ""
    #: Rules that only make sense on the app's own code: a finding about an
    #: analytics SDK calling an analytics API is noise.
    app_code_only: bool = False
    match: Predicate

    @field_validator("id")
    @classmethod
    def _id_shape(cls, value: str) -> str:
        if not RULE_ID.match(value):
            raise ValueError(f"rule id {value!r} must look like W01_WEBVIEW_JS_ENABLED")
        return value

    @model_validator(mode="after")
    def _scope_allows_its_leaves(self):
        """
        A rule cannot ask a question its scope cannot answer.

        `implements` and `empty_override` are properties of a class; asking them
        inside a method scope would silently never match, which is the worst
        possible outcome for a security rule.
        """
        class_only = {"implements", "extends", "empty_override"}
        if self.scope == "method":
            for leaf in self.match.leaves():
                if leaf.kind in class_only:
                    raise ValueError(f"{leaf.kind!r} needs scope 'class' or 'app', not 'method'")
        if not self.match.positive_leaves():
            raise ValueError("a rule needs at least one non-negated leaf to locate evidence")
        return self


class RulePack(Strict):
    pack: str = Field(min_length=2, max_length=40)
    version: str = Field(min_length=1, max_length=20)
    description: str = ""
    rules: list[Rule] = Field(min_length=1, max_length=200)

    @model_validator(mode="after")
    def _unique_ids(self):
        seen = set()
        for rule in self.rules:
            if rule.id in seen:
                raise ValueError(f"duplicate rule id {rule.id!r} in pack {self.pack!r}")
            seen.add(rule.id)
        return self
