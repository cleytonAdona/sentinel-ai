from sentinel.sanitizer import sanitize_code


def test_sanitize_hardcoded_secret():
    code = 'API_KEY = "abc123"'

    result = sanitize_code(code)

    assert result == 'API_KEY = "[REDACTED]"'

def test_sanitize_different_secret_value():
    code = 'API_KEY = "xyz789"'

    result = sanitize_code(code)

    assert result == 'API_KEY = "[REDACTED]"'

def test_sanitize_preserves_normal_variable():
    code = 'USERNAME = "cleyton"'

    result = sanitize_code(code)

    assert result == 'USERNAME = "cleyton"'

def test_sanitize_preserves_same_value_in_normal_variable():
    code = 'API_KEY = "abc123"\nUSERNAME = "abc123"'

    result = sanitize_code(code)

    assert result == 'API_KEY = "[REDACTED]"\nUSERNAME = "abc123"'

def test_sanitize_single_quotes():
    code = "API_KEY = 'abc123'"

    result = sanitize_code(code)

    assert result == 'API_KEY = "[REDACTED]"'

def test_sanitize_secret_in_second_assignment_target():
    code = 'USERNAME = PASSWORD = "abc123"'

    result = sanitize_code(code)

    assert result == 'USERNAME = PASSWORD = "[REDACTED]"'

def test_sanitize_annotated_assignment():
    code = 'API_KEY: str = "abc123"'

    result = sanitize_code(code)

    assert result == 'API_KEY: str = "[REDACTED]"'

def test_sanitize_annotated_assignment_without_value():
    code = "API_KEY: str"

    result = sanitize_code(code)

    assert result == "API_KEY: str"

def test_sanitize_multiple_secrets_on_same_line():
    code = 'API_KEY = "abc123"; PASSWORD = "xyz789"'

    result = sanitize_code(code)

    assert result == 'API_KEY = "[REDACTED]"; PASSWORD = "[REDACTED]"'


def test_sanitize_unicode():
    code = 'NAME = "João"; API_KEY = "abc123"'
    result = sanitize_code(code)

    assert result == 'NAME = "João"; API_KEY = "[REDACTED]"'


def test_sanitize_multiline_secret():
    code = 'API_KEY = """abc\n123"""'
    result = sanitize_code(code)

    assert result == 'API_KEY = "[REDACTED]"'


def test_sanitize_secret_on_different_line():
    code = 'API_KEY = (\n    "abc123"\n)'
    result = sanitize_code(code)

    assert result == 'API_KEY = (\n    "[REDACTED]"\n)'


def test_sanitize_attribute_assignment():
    code = 'config.password = "abc123"'
    result = sanitize_code(code)

    assert result == 'config.password = "[REDACTED]"'


def test_sanitize_dictionary_assignment():
    code = 'config["password"] = "abc123"'
    result = sanitize_code(code)

    assert result == 'config["password"] = "[REDACTED]"'


def test_sanitize_list_assignment():
    code = 'items[0] = "hello"'
    result = sanitize_code(code)

    assert result == 'items[0] = "hello"'
