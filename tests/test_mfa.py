"""
Offline tests for enable_mfa and disable_mfa: disable_mfa needs a current authenticator code or the
account password; enable_mfa with the password signs every other session out.

Run from the repo root (no network, no install needed):

    python3 -I tests/test_mfa.py
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "src"))

from skapi import SkapiError  # noqa: E402
from skapi._cognito import CognitoError  # noqa: E402
from skapi._user import UserMixin  # noqa: E402

GOOD_CODE = "123456"
GOOD_PASSWORD = "right-password"
USERNAME = "svc-user"


class _Pool:
    """A user pool that answers like Cognito for one account. Records every call."""

    def __init__(self, enabled=True):
        self.enabled = enabled
        self.calls = []
        self.password_checks = []

    def call(self, operation, access_token, **params):
        self.calls.append((operation, params))
        if operation == "GetUser":
            return {"UserMFASettingList": ["SOFTWARE_TOKEN_MFA"] if self.enabled else []}
        if operation == "VerifySoftwareToken":
            if params["UserCode"] == "111111":
                raise CognitoError("Code mismatch", "ExpiredCodeException")
            if params["UserCode"] == "222222":
                raise CognitoError("Too many", "TooManyFailedAttemptsException")
            if params["UserCode"] == "333333":
                return {"Status": "ERROR"}
            if params["UserCode"] != GOOD_CODE:
                raise CognitoError("Invalid code received for user", "EnableSoftwareTokenMFAException")
            return {"Status": "SUCCESS"}
        if operation == "SetUserMFAPreference":
            self.enabled = params["SoftwareTokenMfaSettings"]["Enabled"]
            self.preference_token = access_token
            return {}
        if operation == "GlobalSignOut":
            self.signed_out_token = access_token
            return {}
        raise AssertionError(f"unexpected call {operation}")

    def authenticate(self, username, password):
        self.calls.append(("Authenticate", {"username": username}))
        if self.fail_sign_in or password != GOOD_PASSWORD:
            raise CognitoError("Incorrect username or password.", "NotAuthorizedException")
        return username, "new-access-token"

    fail_sign_in = False
    preference_token = None
    signed_out_token = None

    def verify_password(self, username, password):
        self.password_checks.append(username)
        if password != GOOD_PASSWORD:
            raise CognitoError("Incorrect username or password.", "NotAuthorizedException")

    def ops(self):
        return [c[0] for c in self.calls]


class _Client(UserMixin):
    """Just enough of a signed-in client. Nothing here goes on the wire."""

    def __init__(self, enabled=True, signed_in=True, anonymous=False, openid=None):
        self.pool = _Pool(enabled)
        self._is_signed_in = signed_in
        self._user = {"user_id": "u1", "anonymous": anonymous} if signed_in else None
        self._cognito_username = USERNAME if signed_in else None
        self._openid_password_user = USERNAME if openid == "password" else None
        self._openid_user = USERNAME if openid else None
        self.session_token = "access-token"

    def _ensure_connection(self):
        pass

    def _signed_in(self):
        return self._is_signed_in

    def _access_token(self):
        return self.session_token

    def _user_pool(self):
        return self.pool

    def _authenticate(self, name, password, raw=False, **_):
        # what the real sign-in does to this object, without the wire
        try:
            _, token = self.pool.authenticate(name, password)
        except CognitoError as err:
            raise SkapiError("Incorrect username or password.", "INCORRECT_USERNAME_OR_PASSWORD", err) from None
        self.session_token = token
        self._cognito_username = name
        self._openid_user = None
        self._openid_password_user = None
        return self._user

    def _clear_session(self, local_only=True):
        self._is_signed_in = False
        self._user = None
        self._cognito_username = None
        self.session_token = None


class DisableMfa(unittest.TestCase):
    def assertSkapiError(self, _code, _message, _fn, *a, **k):
        with self.assertRaises(SkapiError) as ctx:
            _fn(*a, **k)
        self.assertEqual(ctx.exception.code, _code)
        if _message is not None:
            self.assertEqual(ctx.exception.message, _message)
        return ctx.exception

    def test_no_proof_is_refused(self):
        c = _Client()
        msg = 'A current code from the authenticator app ("code") or the account password ("password") is required to turn off MFA.'
        self.assertSkapiError("INVALID_PARAMETER", msg, c.disable_mfa)
        self.assertSkapiError("INVALID_PARAMETER", msg, c.disable_mfa, code="", password="")
        self.assertEqual(c.pool.calls, [])
        self.assertTrue(c.pool.enabled)

    def test_bad_code_format_is_refused(self):
        c = _Client()
        for bad in ("12345", "1234567", "abcdef", "12 34 5"):
            with self.subTest(code=bad):
                self.assertSkapiError("INVALID_PARAMETER", '"code" should be the 6 digit code from the authenticator app.',
                                      c.disable_mfa, code=bad)
        self.assertEqual(c.pool.calls, [])

    def test_non_string_password_is_refused(self):
        c = _Client()
        self.assertSkapiError("INVALID_PARAMETER", None, c.disable_mfa, password=123456)
        self.assertEqual(c.pool.calls, [])

    def test_wrong_code_keeps_mfa_on(self):
        c = _Client()
        self.assertSkapiError("INVALID_CODE", "Incorrect authenticator code.", c.disable_mfa, code="654321")
        self.assertTrue(c.pool.enabled)
        self.assertNotIn("SetUserMFAPreference", c.pool.ops())

    def test_code_errors_are_mapped(self):
        c = _Client()
        self.assertSkapiError("INVALID_CODE", "This authenticator code was already used. Wait for the next code.",
                              c.disable_mfa, code="111111")
        self.assertSkapiError("REQUEST_EXCEED", "Too many attempts. Please try again later.", c.disable_mfa, code="222222")
        self.assertSkapiError("INVALID_CODE", "Incorrect authenticator code.", c.disable_mfa, code="333333")
        self.assertTrue(c.pool.enabled)

    def test_right_code_turns_mfa_off(self):
        c = _Client()
        self.assertEqual(c.disable_mfa(code=" 123 456 "), "SUCCESS: MFA has been disabled.")
        self.assertFalse(c.pool.enabled)
        self.assertEqual(c.pool.ops(), ["GetUser", "VerifySoftwareToken", "SetUserMFAPreference"])
        self.assertEqual(c.pool.calls[1][1], {"UserCode": GOOD_CODE})
        self.assertEqual(c.pool.password_checks, [])

    def test_code_wins_over_password(self):
        c = _Client()
        self.assertSkapiError("INVALID_CODE", "Incorrect authenticator code.", c.disable_mfa, code="654321", password=GOOD_PASSWORD)
        self.assertEqual(c.pool.password_checks, [])
        self.assertTrue(c.pool.enabled)

    def test_wrong_password_keeps_mfa_on(self):
        c = _Client()
        self.assertSkapiError("INCORRECT_USERNAME_OR_PASSWORD", "The password is not this account's current password.",
                              c.disable_mfa, password="wrong")
        self.assertTrue(c.pool.enabled)
        self.assertEqual(c._cognito_username, USERNAME)  # the session is not replaced

    def test_right_password_turns_mfa_off(self):
        c = _Client()
        self.assertEqual(c.disable_mfa(password=GOOD_PASSWORD), "SUCCESS: MFA has been disabled.")
        self.assertFalse(c.pool.enabled)
        self.assertEqual(c.pool.password_checks, [USERNAME])
        self.assertEqual(c.pool.ops(), ["GetUser", "SetUserMFAPreference"])
        self.assertEqual(c._cognito_username, USERNAME)
        self.assertEqual(c.session_token, "access-token")

    def test_already_off_needs_no_check(self):
        c = _Client(enabled=False)
        self.assertEqual(c.disable_mfa(code="654321"), "SUCCESS: MFA has been disabled.")
        self.assertEqual(c.disable_mfa(password="wrong"), "SUCCESS: MFA has been disabled.")
        self.assertEqual(c.pool.ops(), ["GetUser", "GetUser"])
        self.assertEqual(c.pool.password_checks, [])

    def test_openid_session_cannot_use_password(self):
        msg = ("This session was signed in with an OpenID provider and has no password to check. "
               "Give a current code from the authenticator app instead.")
        for kind in ("password", "proof"):
            with self.subTest(sign_in=kind):
                c = _Client(openid=kind)
                self.assertSkapiError("INVALID_REQUEST", msg, c.disable_mfa, password="anything")
                self.assertTrue(c.pool.enabled)
                self.assertEqual(c.pool.password_checks, [])
                self.assertEqual(c.disable_mfa(code=GOOD_CODE), "SUCCESS: MFA has been disabled.")
                self.assertFalse(c.pool.enabled)

    def test_login_is_required(self):
        c = _Client(signed_in=False)
        self.assertSkapiError("INVALID_REQUEST", "User login is required.", c.disable_mfa, code=GOOD_CODE)

    def test_anonymous_is_refused(self):
        c = _Client(anonymous=True)
        self.assertSkapiError("INVALID_REQUEST", "Anonymous accounts cannot turn off MFA.", c.disable_mfa, password=GOOD_PASSWORD)
        self.assertEqual(c.pool.calls, [])


class EnableMfa(unittest.TestCase):
    def assertSkapiError(self, _code, _message, _fn, *a, **k):
        with self.assertRaises(SkapiError) as ctx:
            _fn(*a, **k)
        self.assertEqual(ctx.exception.code, _code)
        if _message is not None:
            self.assertEqual(ctx.exception.message, _message)
        return ctx.exception

    def test_no_password_signs_nothing_out(self):
        c = _Client(enabled=False)
        self.assertEqual(c.enable_mfa(GOOD_CODE), "SUCCESS: MFA has been enabled.")
        self.assertTrue(c.pool.enabled)
        self.assertEqual(c.pool.ops(), ["VerifySoftwareToken", "SetUserMFAPreference"])
        self.assertEqual(c.pool.password_checks, [])

    def test_wrong_password_changes_nothing(self):
        c = _Client(enabled=False)
        self.assertSkapiError("INCORRECT_USERNAME_OR_PASSWORD", "The password is not this account's current password.",
                              c.enable_mfa, GOOD_CODE, password="wrong")
        self.assertFalse(c.pool.enabled)
        self.assertEqual(c.pool.ops(), ["GetUser"])
        self.assertEqual(c.session_token, "access-token")

    def test_wrong_code_changes_nothing(self):
        c = _Client(enabled=False)
        self.assertSkapiError("INVALID_CODE", "Incorrect authenticator code.", c.enable_mfa, "654321", password=GOOD_PASSWORD)
        self.assertFalse(c.pool.enabled)
        self.assertNotIn("GlobalSignOut", c.pool.ops())
        self.assertEqual(c.session_token, "access-token")

    def test_password_signs_out_others_and_keeps_this_session(self):
        c = _Client(enabled=False)
        self.assertEqual(c.enable_mfa(GOOD_CODE, password=GOOD_PASSWORD), "SUCCESS: MFA has been enabled.")
        self.assertEqual(c.pool.ops(), ["GetUser", "VerifySoftwareToken", "GlobalSignOut", "Authenticate", "SetUserMFAPreference"])
        self.assertEqual(c.pool.signed_out_token, "access-token")
        self.assertEqual(c.pool.calls[3][1], {"username": USERNAME})
        self.assertEqual(c.pool.preference_token, "new-access-token")  # set with the new session
        self.assertTrue(c.pool.enabled)
        self.assertTrue(c._signed_in())
        self.assertEqual(c._cognito_username, USERNAME)
        self.assertEqual(c.session_token, "new-access-token")

    def test_already_on_signs_nothing_out(self):
        c = _Client(enabled=True)
        self.assertEqual(c.enable_mfa(GOOD_CODE, password=GOOD_PASSWORD), "SUCCESS: MFA has been enabled.")
        self.assertEqual(c.pool.ops(), ["GetUser", "VerifySoftwareToken", "SetUserMFAPreference"])
        self.assertEqual(c.pool.password_checks, [USERNAME])
        self.assertEqual(c.session_token, "access-token")

    def test_openid_session_with_password_is_refused(self):
        for kind in ("password", "proof"):
            with self.subTest(sign_in=kind):
                c = _Client(enabled=False, openid=kind)
                self.assertSkapiError("INVALID_REQUEST",
                                      'This session was signed in with an OpenID provider and has no password to check. '
                                      'Turn on MFA without "password".', c.enable_mfa, GOOD_CODE, password="anything")
                self.assertFalse(c.pool.enabled)
                self.assertEqual(c.pool.password_checks, [])
                self.assertNotIn("VerifySoftwareToken", c.pool.ops())
                self.assertEqual(c.enable_mfa(GOOD_CODE), "SUCCESS: MFA has been enabled.")

    def test_failed_sign_in_again_clears_the_session(self):
        c = _Client(enabled=False)
        c.pool.fail_sign_in = True
        err = self.assertSkapiError("INVALID_REQUEST",
                                    "Every session was signed out, but this one could not sign in again. "
                                    "MFA is still off: sign in and turn it on again.",
                                    c.enable_mfa, GOOD_CODE, password=GOOD_PASSWORD)
        self.assertIsInstance(err.cause, SkapiError)
        self.assertEqual(c.pool.ops(), ["GetUser", "VerifySoftwareToken", "GlobalSignOut", "Authenticate"])
        self.assertFalse(c.pool.enabled)
        self.assertFalse(c._signed_in())
        self.assertIsNone(c._user)
        self.assertIsNone(c.session_token)

    def test_bad_password_type_is_refused(self):
        c = _Client(enabled=False)
        self.assertSkapiError("INVALID_PARAMETER", None, c.enable_mfa, GOOD_CODE, password=123)
        self.assertEqual(c.pool.calls, [])


if __name__ == "__main__":
    unittest.main()
