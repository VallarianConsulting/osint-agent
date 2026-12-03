from osint_agent.settings import DEFAULTS, load_settings


def test_defaults_when_nothing_is_set():
    s = load_settings({})
    assert s.timeout_seconds == DEFAULTS["timeout_seconds"]
    assert s.warnings == []


def test_valid_values_are_honoured():
    s = load_settings({"OSINT_TIMEOUT_SECONDS": "3", "OSINT_MAX_CALLS_PER_MINUTE": "2"})
    assert s.timeout_seconds == 3
    assert s.max_calls_per_minute == 2
    assert s.warnings == []


def test_invalid_values_keep_the_default_and_say_so():
    s = load_settings({"OSINT_TIMEOUT_SECONDS": "no", "OSINT_MAX_CALLS_PER_MINUTE": "900"})
    assert s.timeout_seconds == DEFAULTS["timeout_seconds"]
    assert s.max_calls_per_minute == DEFAULTS["max_calls_per_minute"]
    assert len(s.warnings) == 2


def test_empty_value_is_ignored_not_warned():
    s = load_settings({"OSINT_TIMEOUT_SECONDS": ""})
    assert s.timeout_seconds == DEFAULTS["timeout_seconds"]
    assert s.warnings == []


def test_no_host_is_hardcoded_in_the_package():
    import pathlib
    hosts = [p.name for p in pathlib.Path("osint_agent").rglob("*.py")
            if "openai.com" in p.read_text(encoding="utf-8").lower()]
    assert hosts == [], f"a host is hardcoded in {hosts}"
