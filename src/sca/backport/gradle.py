"""Gradle and Maven declarations read as text, never from a build (5.3): coordinates with a version,
plugins, tool versions, version catalogs, poms, and the expansion of a changed BOM from its poms."""

from __future__ import annotations

import re
import tomllib
import xml.etree.ElementTree as ET
from typing import NamedTuple

from .change import Change, Diff, changed
from .files import SHAPE_ERRORS

JVM_FILE = re.compile(r"(^|/)(build\.gradle(\.kts)?|settings\.gradle(\.kts)?|gradle\.properties|libs\.versions\.toml|pom\.xml)$")
DEPTH = 4  # parent chain and import recursion
TOOLS = ("jacoco", "checkstyle", "pmd", "spotbugs", "lombok")  # blocks whose ``toolVersion`` or ``version`` is a tool version
BOM_PLUGINS = {"org.springframework.boot": "org.springframework.boot:spring-boot-dependencies"}
CONFIGURATION = (r"(?:implementation|api|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly|testCompileOnly|annotationProcessor|"
                 r"testAnnotationProcessor|classpath|developmentOnly|compile|runtime|testCompile|[a-zA-Z]+Implementation|[a-zA-Z]+Api)")
RE_COORD = re.compile(r"\b" + CONFIGURATION + r"""\s*\(?\s*(?P<bom>(?:enforcedPlatform|platform)\s*\(\s*)?['"]([\w.\-]+):([\w.\-]+)(?::((?:[\w.+\-]|\$\{[^}'\"]+\}|\$\w+)+))?(?::[\w\-.]+)?['"]""")
RE_VCOORD = re.compile(r"""['"]([\w.\-]+):([\w.\-]+):((?:[\w.+\-]|\$\{[^}'\"]+\}|\$\w+)+)(?::[\w\-.]+)?['"]""")  # a versioned coordinate anywhere: force, strictly, constraints
RE_SUBSTITUTED = re.compile(r"""\bsubstitute\s*\(?\s*module\s*\(\s*['"][^'"]*['"]\s*\)\s*\)?""")  # dependencySubstitution: the replaced coordinate is no declaration
RE_MAVEN_BOM = re.compile(r"""\bmavenBom\s*\(?\s*['"]([\w.\-]+):([\w.\-]+):""")  # io.spring.dependency-management
RE_CATALOG_BOM = re.compile(r"\b(?:enforcedPlatform|platform)\s*\(\s*([A-Za-z]\w*(?:\.\w+)+)")  # platform(libs.some.bom)
RE_ALIAS = re.compile(r"\b[A-Za-z]\w*(?:\.\w+)+")  # libs.foo, libs.bundles.x, libs.plugins.y
RE_PLUGIN = re.compile(r"""\bid\s*\(?\s*['"]([\w.\-]+)['"]\s*\)?\s*version\s*\(?\s*['"]([^'"]+)['"]""")
RE_TOOL = re.compile(r"""^\s*(toolVersion|version)\s*=\s*['"]([^'"]+)['"]""")
RE_BLOCK = re.compile(r"^(\w+)\s*\{")
RE_TOOL_LINE = re.compile(r"""^(\w+)\s*\{\s*(?:toolVersion|version)\s*=\s*['"]([^'"]+)['"]""")  # ``checkstyle { toolVersion = 'x' }``
RE_PROP = re.compile(r"""^\s*(?:ext\.)?(\w+)\s*=\s*['"]?([^'"\s]+)['"]?\s*$""")
RE_SUB = re.compile(r"\$\{([\w.\-]+)\}|\$(\w+)")


class Declared(NamedTuple):
    versions: dict[str, set[str | None]]  # key -> versions; None = declared without a version (BOM-managed)
    boms: set[str]  # keys that are BOMs: platform(), the Spring Boot plugin, a Maven parent, an import-scope pom
    files: dict[str, set[str]]  # file -> the keys it declares or uses (a catalog alias in a build file uses its entry)


def subst(text: str | None, props: dict[str, str]) -> str | None:
    return RE_SUB.sub(lambda m: props.get(m.group(1) or m.group(2), m.group(0)), text) if text else text


def parse_gradle(files: dict[str, str], out: Declared, aliases: dict[str, tuple[str, ...]]) -> None:
    props = {}
    for path, text in files.items():
        if path.endswith("gradle.properties"):
            props.update({k.strip(): v.strip() for k, v in (line.split("=", 1) for line in text.splitlines() if "=" in line and not line.lstrip().startswith("#"))})
        elif path.endswith(".gradle"):
            for line in text.splitlines():
                if (m := RE_PROP.match(line)) and not line.startswith(" " * 8):
                    props.setdefault(m.group(1), m.group(2))
    for path, text in files.items():
        if not path.endswith((".gradle", ".gradle.kts")):
            continue
        add = lambda key, version: (out.versions.setdefault(key, set()).add(version), out.files.setdefault(path, set()).add(key))  # noqa: E731, B023
        block = ""
        for line in text.splitlines():
            if m := RE_BLOCK.match(line):
                block = m.group(1)
            elif line.startswith("}"):
                block = ""
            if m := RE_PLUGIN.search(line):
                add(f"plugin:{m.group(1)}", subst(m.group(2), props))
                if m.group(1) in BOM_PLUGINS:
                    out.boms.add(f"plugin:{m.group(1)}")
            if (m := RE_TOOL_LINE.match(line)) and m.group(1) in TOOLS:
                add(f"tool:{m.group(1)}", subst(m.group(2), props))
            elif (m := RE_TOOL.match(line)) and block in TOOLS:
                add(f"tool:{block}", subst(m.group(2), props))
            if m := RE_MAVEN_BOM.search(line):
                out.boms.add(f"{m.group(1)}:{m.group(2)}")
            for m in RE_CATALOG_BOM.finditer(line):
                if m.group(1) in aliases:
                    out.boms.update(aliases[m.group(1)])
            for m in RE_ALIAS.finditer(line):
                parts = m.group().split(".")
                if used := next((aliases[a] for n in range(len(parts), 1, -1) if (a := ".".join(parts[:n])) in aliases), ()):
                    out.files.setdefault(path, set()).update(used)
            seen = set()
            line = RE_SUBSTITUTED.sub("", line)  # what a substitution uses instead is a declaration, what it replaces is not
            for m in RE_COORD.finditer(line):
                group, artifact, version = m.group(2, 3, 4)
                seen.add((group, artifact))
                add(f"{group}:{artifact}", subst(version, props) if version else None)
                if m.group("bom"):
                    out.boms.add(f"{group}:{artifact}")
            for m in RE_VCOORD.finditer(line):
                if m.group(1, 2) not in seen:
                    add(f"{m.group(1)}:{m.group(2)}", subst(m.group(3), props))


def parse_catalog(path: str, name: str, text: str, out: Declared, aliases: dict[str, tuple[str, ...]]) -> None:
    """Versions of a catalog ``name`` (``libs`` for ``libs.versions.toml``); ``aliases`` maps ``libs.some.alias``, ``libs.bundles.x`` and ``libs.plugins.y`` to the keys."""
    table = tomllib.loads(text)
    versions = table.get("versions", {})

    def resolve(value):
        if isinstance(value, dict):
            return (value.get("ref") and versions.get(value["ref"])) or value.get("require") or value.get("strictly") or value.get("prefer")
        return value if isinstance(value, str) else None

    dotted = lambda alias: re.sub(r"[-_]", ".", alias)
    keys = out.files.setdefault(path, set())
    for alias, lib in (table.get("libraries") or {}).items():
        if isinstance(lib, dict):
            key = lib.get("module") or f"{lib.get('group')}:{lib.get('name')}"
            out.versions.setdefault(key, set()).add(resolve(lib.get("version")) if "version" in lib else None)
            aliases[f"{name}.{dotted(alias)}"] = (key,)
            keys.add(key)
    for alias, plugin in (table.get("plugins") or {}).items():
        if isinstance(plugin, dict) and "id" in plugin:
            out.versions.setdefault(f"plugin:{plugin['id']}", set()).add(resolve(plugin.get("version")))
            aliases[f"{name}.plugins.{dotted(alias)}"] = (f"plugin:{plugin['id']}",)
            keys.add(f"plugin:{plugin['id']}")
            if plugin["id"] in BOM_PLUGINS:
                out.boms.add(f"plugin:{plugin['id']}")
    for alias, members in (table.get("bundles") or {}).items():
        aliases[f"{name}.bundles.{dotted(alias)}"] = tuple(k for m in members for k in aliases.get(f"{name}.{dotted(m)}", ()))


def parse_xml(text: str) -> ET.Element:
    return ET.fromstring(re.sub(r"""\sxmlns=(?:"[^"]+"|'[^']+')""", "", text, count=1))


def pom_properties(root: ET.Element) -> dict[str, str]:
    props = {e.tag: (e.text or "").strip() for e in root.findall("properties/*")}
    parent = root.find("parent")
    props["project.version"] = root.findtext("version") or (parent.findtext("version") if parent is not None else "")
    return props


def parse_pom(path: str, text: str, out: Declared) -> None:
    root = parse_xml(text)
    props = pom_properties(root)
    if (parent := root.find("parent")) is not None:
        key = f"parent:{parent.findtext('groupId')}:{parent.findtext('artifactId')}"
        out.versions.setdefault(key, set()).add(parent.findtext("version"))
        out.files.setdefault(path, set()).add(key)
        out.boms.add(key)
    for dep in root.iter("dependency"):
        key = f"{dep.findtext('groupId')}:{dep.findtext('artifactId')}"
        out.versions.setdefault(key, set()).add(subst(dep.findtext("version"), props))
        out.files.setdefault(path, set()).add(key)
        if dep.findtext("scope") == "import" and dep.findtext("type") == "pom":
            out.boms.add(key)


def declared(files: dict[str, str]) -> Declared:
    out, aliases = Declared({}, set(), {}), {}
    for path, text in files.items():
        try:
            if path.endswith(".versions.toml"):
                parse_catalog(path, path.rsplit("/", 1)[-1].removesuffix(".versions.toml"), text, out, aliases)
            elif path.endswith("pom.xml"):
                parse_pom(path, text, out)
        except (*SHAPE_ERRORS, ET.ParseError):
            continue
    parse_gradle(files, out, aliases)
    return out


class Poms:
    """Poms read through the registry (``pom(group, artifact, version) -> text``, ``LookupError`` when absent), cached by coordinate."""

    def __init__(self, registry) -> None:
        self.registry = registry
        self.cache: dict[tuple[str, str, str], ET.Element] = {}

    def get(self, group: str, artifact: str, version: str) -> ET.Element:
        key = (group, artifact, version)
        if key not in self.cache:
            self.cache[key] = parse_xml(self.registry.pom(*key))
        return self.cache[key]


def coordinate(element: ET.Element | None) -> tuple[str, str, str]:
    return tuple(element.findtext(name) or "" for name in ("groupId", "artifactId", "version"))


def inherited(poms: Poms, root: ET.Element, depth: int) -> dict[str, str]:
    """The properties of a pom: its parent chain first, then its own."""
    parent = root.find("parent")
    props = inherited(poms, poms.get(*coordinate(parent)), depth + 1) if parent is not None and depth < DEPTH else {}
    return {**props, **pom_properties(root)}


def entries(poms: Poms, root: ET.Element, depth: int) -> dict[tuple[str, str, str], ET.Element]:
    """The dependencyManagement entries of a pom, its parent chain's first, a child's entry replacing the parent's."""
    parent = root.find("parent")
    out = entries(poms, poms.get(*coordinate(parent)), depth + 1) if parent is not None and depth < DEPTH else {}
    for dep in root.findall("dependencyManagement/dependencies/dependency"):
        out[dep.findtext("groupId") or "", dep.findtext("artifactId") or "", dep.findtext("scope") or ""] = dep
    return out


def managed(poms: Poms, group: str, artifact: str, version: str, depth: int = 0) -> dict[str, str]:
    """``group:artifact`` -> the version a BOM manages (inherited and own entries, the import-scope poms below it)."""
    root = poms.get(group, artifact, version)
    props = inherited(poms, root, depth)
    out = {}
    for dep in entries(poms, root, depth).values():
        dep_group, dep_artifact, dep_version = (subst(dep.findtext(name) or "", props) for name in ("groupId", "artifactId", "version"))
        if dep.findtext("scope") == "import" and dep.findtext("type") == "pom":
            if depth < DEPTH:
                out.update(managed(poms, dep_group, dep_artifact, dep_version, depth + 1))
        elif dep_version:
            out[f"{dep_group}:{dep_artifact}"] = dep_version
    return out


def bom_coordinate(key: str) -> tuple[str, str]:
    key = BOM_PLUGINS.get(key.removeprefix("plugin:"), key.removeprefix("parent:")) if key.startswith(("plugin:", "parent:")) else key
    group, artifact = key.split(":")
    return group, artifact


def bom_changes(before: Declared, after: Declared, poms: Poms) -> list[Change]:
    """A changed BOM: the coordinates the repo declares without a version are compared at their managed versions
    (every version the BOM has in either tree)."""
    direct = {k for k, v in after.versions.items() if None in v and not k.startswith(("plugin:", "tool:", "parent:"))}
    out = []
    for key in sorted(before.boms | after.boms):
        old, new = before.versions.get(key, set()) - {None}, after.versions.get(key, set()) - {None}
        if old == new or not old or not new:
            continue
        group, artifact = bom_coordinate(key)
        try:
            managed_old = [managed(poms, group, artifact, v) for v in sorted(old)]
            managed_new = [managed(poms, group, artifact, v) for v in sorted(new)]
        except (LookupError, ET.ParseError):
            out.append(Change(key, tuple(sorted(old)), tuple(sorted(new)), True, "bom unreadable"))
            continue
        for name in sorted(direct):
            old_versions, new_versions = {m[name] for m in managed_old if name in m}, {m[name] for m in managed_new if name in m}
            if old_versions and new_versions and old_versions != new_versions:
                change = changed(name, old_versions, new_versions, f"bom {group}:{artifact}")
                if change.major and change.note != "unparsable":
                    out.append(change)
    return out


def diff(before_files: dict[str, str], after_files: dict[str, str], poms: Poms, base_files: dict[str, str] | None = None) -> Diff:
    """Declaration changes between two trees; ``*_files`` hold every Gradle and Maven declaration file of a tree. ``removed``: the keys a file
    no longer declares or uses while the file declared them at ``base_files`` (without it, in ``before_files``); per file, so a declaration
    another module keeps is still removed from this one."""
    before, after = declared(before_files), declared(after_files)
    changes = []
    for key in sorted(before.versions.keys() & after.versions.keys()):
        old, new = before.versions[key] - {None}, after.versions[key] - {None}
        if old != new and old and new:
            changes.append(changed(key, old, new))
    added = sorted(k for k in after.versions.keys() - before.versions.keys() if not k.startswith("tool:"))
    start = declared(base_files).files if base_files is not None else before.files
    removed = sorted({k for path, keys in before.files.items() for k in keys - after.files.get(path, set()) if k in start.get(path, set()) and not k.startswith("tool:")})
    return Diff(changes + bom_changes(before, after, poms), added, removed)
