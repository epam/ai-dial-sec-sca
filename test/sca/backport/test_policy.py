from datetime import date

import pytest
from sca.backport.policy import DEFAULT_REGISTRIES, Policy, PolicyError, parse

FULL = """
enabled = true
dry_run = true
assist = true
schedule = "fri"
allowed_registries = ["pypi.org", "download.pytorch.org"]

[lines."0.3"]
eol = 2026-06-30
exclude = false
[lines."0.3".toolchain]
node = "22"
python = "3.12"
java = "21"

[lines."0.2"]
exclude = true
"""


def test_defaults():
    assert parse("") == Policy()
    policy = parse("")
    assert (policy.enabled, policy.dry_run, policy.assist, policy.schedule) == (False, False, False, "mon")
    assert policy.allowed_registries == DEFAULT_REGISTRIES and not policy.lines


def test_full():
    policy = parse(FULL)
    assert (policy.enabled, policy.dry_run, policy.assist, policy.schedule) == (True, True, True, "fri")
    assert policy.allowed_registries == ("download.pytorch.org", "files.pythonhosted.org", "pypi.org", "registry.npmjs.org")  # defaults + given, deduped, sorted
    assert policy.lines["0.3"].eol == date(2026, 6, 30) and policy.lines["0.3"].toolchain["java"] == "21"
    assert policy.lines["0.2"].exclude and policy.lines["0.2"].eol is None


@pytest.mark.parametrize(
    "text, message",
    [
        ("enabled = ", "not valid TOML"),
        ('enabled = "yes"', "enabled: expected bool"),
        ("dry_run = 1", "dry_run: expected bool"),
        ('schedule = "monday"', "schedule: expected one of"),
        ("schedule = 1", "schedule: expected str"),
        ("allowed_registries = [1]", "allowed_registries: expected a list of host names"),
        ('allowed_registries = "pypi.org"', "allowed_registries: expected list"),
        ("unknown = 1", "unknown field(s) unknown"),
        ('[lines."1"]', "not a release line of the form X.Y"),
        ('[lines."1.0"]\neol = "2026-01-01"', "eol: expected a date"),
        ('[lines."1.0"]\neol = 2026-01-01T10:00:00', "eol: expected a date"),
        ('[lines."1.0"]\nexclude = "yes"', "exclude: expected bool"),
        ('[lines."1.0"]\nother = 1', "lines.1.0.: unknown field(s) other"),
        ('[lines."1.0".toolchain]\nruby = "3"', "unknown field(s) ruby"),
        ('[lines."1.0".toolchain]\nnode = 22', "toolchain.node: expected a non-empty string"),
        ('lines = {"1.0" = 1}', "lines.1.0: expected a table"),
    ],
)
def test_invalid(text, message):
    with pytest.raises(PolicyError, match=message.replace("(", r"\(").replace(")", r"\)")):
        parse(text)


def test_hashed_policy_has_the_repo_fields_and_only_the_entry_of_the_line():
    policy = parse(FULL)
    hashed = policy.hashed("0.3", "deps")
    assert hashed == {
        "enabled": True, "dry_run": True, "assist": True, "schedule": "fri",
        "allowed_registries": ["download.pytorch.org", "files.pythonhosted.org", "pypi.org", "registry.npmjs.org"], "base_registry": None,
        "line": {"eol": "2026-06-30", "exclude": False, "toolchain": {"java": "21", "node": "22", "python": "3.12"}},
        "demotion": {"on_red": "stop", "grace_hours": 0, "checks": "required", "restart_after_days": None},
    }
    assert policy.hashed("0.2", "deps")["line"] == {"eol": None, "exclude": True, "toolchain": {}}
    assert policy.hashed("0.9", "deps")["line"] == {"eol": None, "exclude": False, "toolchain": {}}
    other = parse(FULL.replace("exclude = true", "exclude = false"))
    assert other.hashed("0.3", "deps") == hashed  # the entry of 0.2 is not hashed for 0.3


def test_window_narrowing():
    policy = parse(FULL)
    assert policy.line_code("0.3", date(2026, 6, 30)) is None  # still in the window on the eol day
    assert policy.line_code("0.3", date(2026, 7, 1)) == "line: eol"
    assert policy.line_code("0.2", date(2026, 1, 1)) == "line: excluded"
    assert policy.line_code("0.4", date(2030, 1, 1)) is None
    assert policy.narrow(["0.4", "0.3"], date(2026, 7, 1)) == ["0.4"]  # minus, no replacement
    assert policy.narrow(["0.4", "0.3"], date(2026, 6, 1)) == ["0.4", "0.3"]
    assert policy.narrow(["0.4", "0.3"], date(2026, 6, 1), ["0.3"]) == ["0.3"]
    assert policy.narrow(["0.4", "0.3"], date(2026, 6, 1), ["0.3", "0.1"]) == ["0.3"]  # never an extension


def test_allowed_registries_add_to_the_defaults_deduped():
    assert parse('allowed_registries = ["b.example", "pypi.org", "b.example"]').allowed_registries == (
        "b.example", "files.pythonhosted.org", "pypi.org", "registry.npmjs.org")


def test_the_lines_input_excludes_what_it_leaves_out():
    policy = parse("")
    today = date(2026, 12, 14)
    assert policy.line_code("1.2", today, ["1.3"]) == "line: excluded"
    assert policy.line_code("1.2", today, ["1.2"]) is None and policy.line_code("1.2", today) is None


def test_base_registry_is_a_validated_host_with_no_default():
    assert parse("").base_registry is None and parse('base_registry = "reg.corp.example.com"').base_registry == "reg.corp.example.com"
    assert parse('base_registry = "reg.corp.example.com"').hashed("1.0", "deps")["base_registry"] == "reg.corp.example.com"
    for bad in ("https://reg.corp.example.com", "reg.corp.example.com:5000", "reg.corp.example.com/x", "Reg.Corp.example", "localhost", "a b.example", 5):
        with pytest.raises(PolicyError):
            parse(f"base_registry = {bad!r}" if isinstance(bad, int) else f'base_registry = "{bad}"')


def test_demotion_is_per_lane_validated_and_hashed_for_its_own_lane_only():
    policy = parse('[demotion.deps]\ngrace_hours = 12\nchecks = ["build", "lint"]\nrestart_after_days = 14\n[demotion.image]\nrestart_after_days = 3\n')
    deps, image = policy.demotion["deps"], policy.demotion["image"]
    assert (deps.on_red, deps.grace_hours, deps.checks, deps.restart_after_days) == ("stop", 12, ("build", "lint"), 14)
    assert (image.grace_hours, image.checks, image.restart_after_days) == (0, "required", 3)
    assert policy.hashed("1.0", "deps")["demotion"] != policy.hashed("1.0", "image")["demotion"]
    assert parse("").demotion["deps"] == parse("[demotion.image]\ngrace_hours = 0\n").demotion["deps"]


@pytest.mark.parametrize("text", [
    '[demotion.deps]\non_red = "closing-only"\n',  # not available until RO3
    '[demotion.deps]\non_red = "close"\n', '[demotion.deps]\ngrace_hours = -1\n', '[demotion.deps]\nrestart_after_days = 0\n',
    '[demotion.deps]\nchecks = []\n', '[demotion.deps]\nchecks = "all"\n', '[demotion.deps]\nbogus = 1\n', '[demotion.both]\ngrace_hours = 1\n', "demotion = 1\n",
])
def test_an_invalid_demotion_is_a_policy_error(text):
    with pytest.raises(PolicyError):
        parse(text)
