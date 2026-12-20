from sca.backport import files
from sca.backport.files import is_dep, is_lock, is_pm_config, properties, wrapper_ok

URL = "distributionUrl=https\\://services.gradle.org/distributions/gradle-8.14-bin.zip\n"


def test_workflow_files_are_never_dependency_files():
    assert is_dep("package.json", (".ci/",)) and not is_dep(".ci/package.json", (".ci/",)) and is_dep(".github/package.json", (".ci/",)) and is_dep("a/.ci/pom.xml", (".ci/",))
    assert is_lock("x/Pipfile.lock") and not is_lock("Pipfile") and is_pm_config("web/.npmrc") and not is_pm_config("npmrc")


def test_properties_unescape_the_url():
    assert properties("# c\na=b\nu=https\\://x.org/y\n") == {"a": "b", "u": "https://x.org/y"}


def test_wrapper_needs_the_gradle_host_and_a_checksum_that_changes_with_the_url():
    old = URL.replace("8.14", "8.13") + "distributionSha256Sum=aa\n"
    assert wrapper_ok(old, URL + "distributionSha256Sum=bb\n")
    assert not wrapper_ok(old, URL)  # no checksum
    assert not wrapper_ok(old, URL.replace("8.14", "8.13") + "distributionSha256Sum=bb\n")  # url unchanged
    assert not wrapper_ok(old, URL + "distributionSha256Sum=aa\n")  # checksum unchanged
    assert not wrapper_ok(old, URL.replace("services.gradle.org", "mirror.example.com") + "distributionSha256Sum=bb\n")
    assert wrapper_ok("", URL + "distributionSha256Sum=bb\n")


def test_hostile_lock_text_is_unsupported_not_a_crash():
    assert files.unsupported_lock("package-lock.json", "[" * 100000)
    assert files.unsupported_lock("package-lock.json", '{"lockfileVersion": true}') and files.unsupported_lock("npm-shrinkwrap.json", '{"lockfileVersion": 3.0}')
    assert not files.unsupported_lock("package-lock.json", '{"lockfileVersion": 3}')
