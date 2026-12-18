from dataclasses import replace

import http.cookiejar
import pytest

from attack_runner import DvwaConfig, DvwaError, dvwa_login, parse_user_token

SAMPLE_LOGIN_PAGE = """<!DOCTYPE html>
<html>
<body>
<div id="container">
<form action="login.php" method="post" name="login">
  <fieldset>
    <label for="user">Username</label>
    <input type="text" class="loginInput" size="20" name="username" value="">
    <label for="pass">Password</label>
    <input type="password" class="loginInput" size="20" name="password" value="" autocomplete="off">
    <br />
    <input type='hidden' name='user_token' value='6b3c1f0e9a2d4c7f' />
    <input type="submit" value="Login" name="Login">
  </fieldset>
</form>
</div>
</body>
</html>
"""


def test_parse_user_token_from_sample_dvwa_login_page():
    assert parse_user_token(SAMPLE_LOGIN_PAGE) == "6b3c1f0e9a2d4c7f"


def test_parse_user_token_handles_attribute_order_quotes_and_entities():
    reversed_attrs = (
        '<input value="tok&amp;123" type="hidden" name="user_token" />'
    )
    assert parse_user_token(reversed_attrs) == "tok&123"
    mixed_quotes = "<INPUT NAME='user_token' VALUE='abcDEF'>"
    assert parse_user_token(mixed_quotes) == "abcDEF"


def test_parse_user_token_missing_raises():
    with pytest.raises(DvwaError, match="user_token"):
        parse_user_token("<html><body><form></form></body></html>")


class FakeResponse:
    def __init__(self, text: str):
        self._text = text
        self.closed = False

    def read(self) -> bytes:
        return self._text.encode("utf-8")

    def close(self) -> None:
        self.closed = True


SECURITY_PAGE = (
    '<form action="security.php" method="post">'
    "<input type='hidden' name='user_token' value='sec-token' />"
    "<select name='security'><option value='low'>Low</option></select>"
    "</form>"
)


class FakeOpener:
    def __init__(self, login_ok=True, base="/DVWA"):
        self.login_ok = login_ok
        self.base = base
        self.calls = []

    def open(self, url, data=None, timeout=None):
        self.calls.append((url, data))
        prefix = f"http://192.168.56.102{self.base}"
        if url == f"{prefix}/login.php" and data is None:
            return FakeResponse(SAMPLE_LOGIN_PAGE)
        if url == f"{prefix}/login.php" and data is not None:
            if self.login_ok:
                return FakeResponse("<html>Welcome to DVWA</html>")
            return FakeResponse("<html>Login failed</html>")
        if url == f"{prefix}/security.php" and data is None:
            return FakeResponse(SECURITY_PAGE)
        if url == f"{prefix}/security.php" and data is not None:
            return FakeResponse("<html>Security level set</html>")
        if url == f"{prefix}/index.php":
            # Footer markup from DVWA's dvwa/includes/dvwaPage.inc.php.
            return FakeResponse(
                '<div align="left"><em>Username:</em> admin<br />'
                "<em>Security Level:</em> low<br />"
                "<em>Locale:</em> en</div>"
            )
        raise AssertionError(f"unexpected URL {url}")


def make_cookie_jar():
    jar = http.cookiejar.CookieJar()
    cookie = http.cookiejar.Cookie(
        version=0,
        name="PHPSESSID",
        value="session-abc",
        port=None,
        port_specified=False,
        domain="192.168.56.102",
        domain_specified=True,
        domain_initial_dot=False,
        path="/",
        path_specified=True,
        secure=False,
        expires=None,
        discard=True,
        comment=None,
        comment_url=None,
        rest={},
        rfc2109=False,
    )
    jar.set_cookie(cookie)
    return jar


def test_dvwa_login_posts_token_credentials_and_sets_low_security():
    opener = FakeOpener()
    jar = make_cookie_jar()
    cookie = dvwa_login(
        DvwaConfig(), opener=opener, cookie_jar=jar, timeout=3
    )
    assert cookie == "PHPSESSID=session-abc"
    urls = [url for url, _ in opener.calls]
    assert urls[0] == "http://192.168.56.102/DVWA/login.php"
    assert urls[1] == "http://192.168.56.102/DVWA/login.php"
    assert all(url.startswith("http://192.168.56.102/DVWA/") for url in urls)

    login_body = opener.calls[1][1].decode("utf-8")
    assert "username=admin" in login_body
    assert "password=password" in login_body
    assert "user_token=6b3c1f0e9a2d4c7f" in login_body

    security_posts = [
        data
        for url, data in opener.calls
        if url.endswith("/security.php") and data is not None
    ]
    assert len(security_posts) == 1
    security_body = security_posts[0].decode("utf-8")
    assert "security=low" in security_body
    assert "user_token=sec-token" in security_body


def test_dvwa_login_respects_configured_base_path_and_credentials():
    cfg = replace(DvwaConfig(), base_path="/lab-dvwa", username="u", password="p")
    opener = FakeOpener(base="/lab-dvwa")
    jar = make_cookie_jar()
    cookie = dvwa_login(cfg, opener=opener, cookie_jar=jar)
    assert cookie == "PHPSESSID=session-abc"
    assert opener.calls[0][0] == "http://192.168.56.102/lab-dvwa/login.php"
    login_body = opener.calls[1][1].decode("utf-8")
    assert "username=u" in login_body
    assert "password=p" in login_body


def test_dvwa_login_failure_raises():
    opener = FakeOpener(login_ok=False)
    with pytest.raises(DvwaError, match="login failed"):
        dvwa_login(DvwaConfig(), opener=opener, cookie_jar=make_cookie_jar())
