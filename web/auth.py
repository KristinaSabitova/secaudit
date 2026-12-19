"""Sign-in with GitHub, and the session cookie that follows from it.

GitHub rather than passwords: the tool already revolves around GitHub
repositories, and it means no password hashes, no reset emails, and no mail
server to run.
"""

import hashlib
import ipaddress
import json
import os
import secrets
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import User, UserSession

CLIENT_ID_ENV = "GITHUB_OAUTH_CLIENT_ID"
CLIENT_SECRET_ENV = "GITHUB_OAUTH_CLIENT_SECRET"
ADMIN_LOGIN_ENV = "SECAUDIT_ADMIN_GITHUB_LOGIN"
ALLOWED_LOGINS_ENV = "SECAUDIT_ALLOWED_GITHUB_LOGINS"
# The one value of ALLOWED_LOGINS_ENV that opens the instance to any GitHub
# account. Spelling it out is deliberate: an unset variable now closes the
# instance, so nobody opens it to the world by forgetting to set something.
OPEN_REGISTRATION = "*"
# Names the sole owner of a personal instance, which then needs no sign-in.
# Only safe while the app is bound to loopback: it authenticates nobody.
SINGLE_USER_ENV = "SECAUDIT_SINGLE_USER"

COOKIE_NAME = "secaudit_session"
SESSION_DAYS = 30
HTTP_TIMEOUT = 15

AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
TOKEN_URL = "https://github.com/login/oauth/access_token"
USER_URL = "https://api.github.com/user"


class AuthError(Exception):
    """Sign-in could not be completed."""


class AuthUnavailable(AuthError):
    """No OAuth application is configured, so nobody can sign in."""


class NotInvited(AuthError):
    """The account is not on this instance's guest list."""


def _credentials() -> tuple[str, str]:
    client_id = os.environ.get(CLIENT_ID_ENV)
    client_secret = os.environ.get(CLIENT_SECRET_ENV)
    if not client_id or not client_secret:
        raise AuthUnavailable(
            f"{CLIENT_ID_ENV} and {CLIENT_SECRET_ENV} are not set, so sign-in "
            "is disabled. Register a GitHub OAuth App and set both."
        )
    return client_id, client_secret


def allowed_logins() -> set[str]:
    """GitHub logins allowed to sign in. Empty means nobody may."""
    raw = os.environ.get(ALLOWED_LOGINS_ENV, "")
    return {name.strip().lower() for name in raw.split(",") if name.strip()}


def registration_is_open() -> bool:
    """Whether this instance accepts any GitHub account, by explicit choice."""
    return OPEN_REGISTRATION in allowed_logins()


def check_invited(login: str) -> None:
    """Refuse an account this instance has not been told to admit.

    An unset guest list used to mean "anyone", which made an open instance the
    result of not configuring one. It now means "nobody": whoever may sign in
    is named, or OPEN_REGISTRATION is set to say the instance is public on
    purpose. The message stays vague because it is served to a stranger.
    """
    allowed = allowed_logins()
    if not allowed:
        raise NotInvited("this instance is not accepting sign-ins")
    if OPEN_REGISTRATION in allowed:
        return
    if login.lower() not in allowed:
        raise NotInvited(f"{login} is not on this instance\'s guest list")


def is_invited(login: str) -> bool:
    """Whether this account may use the instance right now.

    Checked on every request, not only at sign-in: taking a login off the
    guest list has to end that person's access then, not when a 30-day
    session or a runner token that never expires runs out.
    """
    try:
        check_invited(login)
    except NotInvited:
        return False
    return True


def is_configured() -> bool:
    try:
        _credentials()
        return True
    except AuthUnavailable:
        return False


def check_startup_config() -> None:
    """Refuse to boot on a configuration that would authorise the wrong people.

    Both of the defaults this guards used to be silent. No administrator named
    meant the first account to arrive became one; an empty guest list meant
    everyone. They fail closed now, and an instance with sign-in enabled has to
    say out loud who runs it.
    """
    if not is_configured():
        return          # sign-in is off entirely, so nobody reaches upsert_user
    if not os.environ.get(ADMIN_LOGIN_ENV, "").strip():
        raise RuntimeError(
            f"{ADMIN_LOGIN_ENV} is not set. Name the GitHub login that "
            "administers this instance: it is no longer granted to whoever "
            "signs in first."
        )


def authorize_url(state: str, redirect_uri: str) -> str:
    client_id, _ = _credentials()
    query = urllib.parse.urlencode({
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "state": state,
        # No scopes: only the public profile is needed to identify the account.
        "scope": "",
        "allow_signup": "true",
    })
    return f"{AUTHORIZE_URL}?{query}"


def _post_json(url: str, data: dict, headers: dict) -> dict:
    request = urllib.request.Request(
        url, data=urllib.parse.urlencode(data).encode(),
        headers={"Accept": "application/json", **headers}, method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT) as response:
            return json.loads(response.read())
    except urllib.error.URLError as e:
        raise AuthError(f"could not reach GitHub: {e}") from e


def _get_json(url: str, token: str) -> dict:
    request = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "secaudit",
    })
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT) as response:
            return json.loads(response.read())
    except urllib.error.URLError as e:
        raise AuthError(f"could not reach GitHub: {e}") from e


def exchange_code(code: str, redirect_uri: str) -> dict:
    """Trade an authorization code for the GitHub account that signed in."""
    client_id, client_secret = _credentials()
    token_response = _post_json(TOKEN_URL, {
        "client_id": client_id,
        "client_secret": client_secret,
        "code": code,
        "redirect_uri": redirect_uri,
    }, headers={})
    token = token_response.get("access_token")
    if not token:
        raise AuthError(token_response.get("error_description")
                        or "GitHub did not return an access token")

    profile = _get_json(USER_URL, token)
    if not profile.get("id"):
        raise AuthError("GitHub did not return an account id")
    return profile


def upsert_user(session: Session, profile: dict) -> User:
    """Create or refresh the local record for a GitHub account."""
    github_id = str(profile["id"])
    check_invited(str(profile.get("login") or ""))
    user = session.scalar(select(User).where(User.github_id == github_id))
    if user is None:
        user = User(github_id=github_id)
        session.add(user)
    user.login = str(profile.get("login") or "")[:100]
    user.name = str(profile.get("name") or "")[:200] or None
    user.avatar_url = str(profile.get("avatar_url") or "")[:512] or None

    # Only the account named in the environment administers the instance.
    # This used to fall back to "the first account to sign in", which on a
    # reachable instance is a race a stranger wins by signing in before the
    # owner does — and an admin reads every user's audits. Bootstrapping an
    # administrator is an out-of-band act now, never a matter of arriving first.
    admin_login = os.environ.get(ADMIN_LOGIN_ENV, "").strip().lower()
    user.is_admin = bool(admin_login) and user.login.lower() == admin_login

    session.commit()
    return user


def single_user_login() -> str | None:
    """The account a personal instance runs as, if it is configured as one."""
    return os.environ.get(SINGLE_USER_ENV, "").strip() or None


_LOOPBACK_NAMES = ("127.0.0.1", "localhost", "[::1]")
_STATE_CHANGING = ("POST", "PUT", "PATCH", "DELETE")


def local_request_problem(method: str, host: str | None, origin: str | None,
                          server) -> str | None:
    """Why a personal instance refuses this request, or None if it may serve it.

    It authenticates nobody, so a page on another site must not reach it:
    the connection has to arrive on loopback, the Host header has to name
    loopback on this port (which defeats DNS rebinding), and a state change
    carrying an Origin has to come from that same address (which defeats CSRF).
    """
    port = None
    if server:
        address, port = str(server[0]), server[1]
        try:
            loopback = ipaddress.ip_address(address.strip("[]")).is_loopback
        except ValueError:
            loopback = address.lower() == "localhost"
        if not loopback:
            return "this personal instance only serves connections on loopback"
    names = {f"{n}:{port}" for n in _LOOPBACK_NAMES} if port is not None else set()
    if port is None or port == 80:
        names |= set(_LOOPBACK_NAMES)
    host = (host or "").strip().lower()
    if port is None:
        host = host.rsplit(":", 1)[0] if not host.endswith("]") else host
    if host not in names:
        return "this personal instance only answers to 127.0.0.1, localhost or [::1]"
    if method.upper() in _STATE_CHANGING and origin is not None:
        if origin.strip().lower() not in {f"{s}://{n}" for s in ("http", "https")
                                          for n in names}:
            return "cross-origin requests may not change this personal instance"
    return None


def single_user(session: Session) -> User | None:
    """The owner of a personal instance, created on first use."""
    login = single_user_login()
    if login is None:
        return None
    github_id = f"local:{login.lower()}"
    user = session.scalar(select(User).where(User.github_id == github_id))
    if user is None:
        user = User(github_id=github_id, login=login, is_admin=True)
        session.add(user)
        session.commit()
    return user


def hash_token(token: str) -> str:
    """The stored form of a credential. Every token here is kept this way.

    A session cookie is a bearer credential exactly like a runner token: it
    grants the account to whoever holds it. Storing it verbatim would mean a
    dump of user_sessions — a backup, a read-only replica, a SQL injection —
    hands over every live session. The hash is enough to recognise a token
    presented back, and useless to anyone who only reads the table.
    """
    return hashlib.sha256(token.encode()).hexdigest()


def start_session(session: Session, user: User) -> str:
    """Open a session and return its token. Held only by the browser after."""
    token = secrets.token_urlsafe(32)
    record = UserSession(
        token=hash_token(token),
        user_id=user.id,
        expires_at=datetime.now(timezone.utc) + timedelta(days=SESSION_DAYS),
    )
    session.add(record)
    session.commit()
    return token


def user_for_token(session: Session, token: str | None) -> User | None:
    if not token:
        return None
    record = session.get(UserSession, hash_token(token))
    if record is None:
        return None
    expires_at = record.expires_at
    if expires_at.tzinfo is None:          # SQLite drops the offset
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= datetime.now(timezone.utc):
        session.delete(record)
        session.commit()
        return None
    return session.get(User, record.user_id)


def end_session(session: Session, token: str | None) -> None:
    if not token:
        return
    record = session.get(UserSession, hash_token(token))
    if record is not None:
        session.delete(record)
        session.commit()


def user_to_dict(user: User | None) -> dict | None:
    if user is None:
        return None
    return {
        "login": user.login,
        "name": user.name,
        "avatar_url": user.avatar_url,
        "is_admin": user.is_admin,
    }
