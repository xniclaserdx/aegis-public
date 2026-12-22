"""Authentication tests with private stores, a controllable clock and no email delivery."""

import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault('SECRET_KEY', 'test-secret')
os.environ.setdefault('PASSWORD_PEPPER', 'test-pepper')
os.environ.setdefault('FORCE_HTTPS', 'False')

import app_start_login_register as auth


class AuthLifecycleTests(unittest.TestCase):
    email = 'alex@example.com'

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(
            auth, session_store={}, coupon_store=[], reset_password_tokens=[],
            RATE_LIMIT={}, CSV_FILE=root / 'users.csv',
            TXT_FILE=root / 'log.txt',
        ))
        self.enterContext(patch.dict(auth.app.config, TESTING=True, WTF_CSRF_ENABLED=False,
                                     PREFERRED_URL_SCHEME='https'))
        self.client = auth.app.test_client()
        self.now = self.enterContext(patch.object(auth, 'time', wraps=time)).time
        self.now.return_value = time.time()
        auth.CSV_FILE.write_text(f'{self.email},initial,user,0\n')

    def issue_credentials(self, key, email):
        auth.store_session(key, email, 'user', self.now() + auth.SESSION_LIFETIME_SECONDS)
        user = {'email': email, 'role': 'user', 'hashed_password': 'initial'}
        auth.store_verification_coupon(user, key, 'otp-' + key, '123456')
        token = auth.generate_reset_token(email)
        auth.reset_password_tokens.append(token)
        return token['token']

    def test_navigation_and_missing_pages_do_not_charge_form_limits(self):
        for _ in range(auth.MAX_ATTEMPTS + 1):
            self.assertEqual(self.client.get('/login').status_code, 200)
            self.assertEqual(self.client.get('/missing').status_code, 404)
        self.assertFalse(auth.RATE_LIMIT)

    def test_script_policy_only_allows_app_and_socket_client(self):
        response = self.client.get('/login')
        directives = response.headers['Content-Security-Policy'].split(';')
        script_policy = next(item.strip() for item in directives if item.strip().startswith('script-src '))
        self.assertEqual(script_policy, "script-src 'self' https://cdn.socket.io")

    def test_temporary_limits_are_scoped_to_one_form_and_do_not_extend_on_retry(self):
        auth.time.monotonic.return_value = 100
        for _ in range(auth.MAX_ATTEMPTS):
            self.assertEqual(self.client.post('/verify_code').status_code, 401)
        for _ in range(32):
            response = self.client.post('/verify_code')
            self.assertEqual(response.status_code, 429)
            self.assertEqual(response.headers['Retry-After'], str(auth.RATE_LIMIT_PERIOD))
        self.assertEqual(self.client.get('/verify_code').status_code, 405)
        self.assertEqual(self.client.post('/login').status_code, 200)
        auth.time.monotonic.return_value += auth.RATE_LIMIT_PERIOD
        self.assertEqual(self.client.post('/verify_code').status_code, 401)

    def test_expired_session_is_rejected_before_cleanup(self):
        self.issue_credentials('test', self.email)
        self.client.set_cookie('logged_in', 'test')
        self.assertEqual(self.client.get('/user_access').status_code, 200)
        self.now.return_value += auth.SESSION_LIFETIME_SECONDS
        self.assertEqual(self.client.get('/user_access').status_code, 403)
        self.assertNotIn('test', auth.session_store)

    def test_admin_session_list_hides_tokens_and_expired_accounts(self):
        auth.store_session('admin-secret', self.email, 'admin', self.now() + 60)
        auth.store_session('old-secret', 'old@example.com', 'user', self.now())
        self.client.set_cookie('logged_in', 'admin-secret')
        response = self.client.get('/get_active_sessions')
        self.assertEqual(response.json['sessions'], [auth.get_session('admin-secret')])
        self.assertNotIn(b'admin-secret', response.data)

    def verify(self, key):
        self.client.set_cookie('coupon', key)
        return self.client.post('/verify_code', data={'verification_code': '123456'})

    def test_otp_can_only_create_one_session(self):
        self.issue_credentials('test', self.email)
        self.assertEqual(self.verify('test').status_code, 302)
        self.assertIsNone(self.client.get_cookie('coupon'))
        self.assertEqual(self.client.get_cookie('logged_in').value, 'otp-test')
        self.assertEqual(self.verify('test').status_code, 401)

    def test_expired_otp_is_rejected_even_with_a_cookie(self):
        self.issue_credentials('test', self.email)
        self.now.return_value += auth.VERIFICATION_CODE_EXPIRY_SECONDS
        self.assertEqual(self.verify('test').status_code, 401)
        self.assertIsNone(self.client.get_cookie('logged_in'))
        self.assertFalse(auth.coupon_store)

    def test_account_changes_during_otp_delivery_prevent_login(self):
        for account in ('', f'{self.email},initial,admin,0\n', f'{self.email},changed,user,0\n'):
            with self.subTest(account=account):
                self.issue_credentials('test', self.email)
                auth.CSV_FILE.write_text(account)
                self.assertEqual(self.verify('test').status_code, 401)
                self.assertIsNone(self.client.get_cookie('logged_in'))

    def test_password_check_only_runs_for_matching_email(self):
        users = [
            {'email': 'other@example.com', 'hashed_password': 'scrypt:other'},
            {'email': self.email, 'hashed_password': 'scrypt:match'},
        ]
        with patch.object(auth, 'check_password_hash', return_value=True) as check:
            self.assertEqual(auth.authenticate_user(users, self.email, 'password'), users[1])
        check.assert_called_once_with('scrypt:match', auth.build_password_material('password', self.email))

    def test_smtp_failure_does_not_create_coupon_or_stop_server(self):
        user = auth.get_users_from_csv()[0]
        with patch.object(auth, 'authenticate_user', return_value=user), \
                patch.multiple(auth, MAIL_USER='mail', MAIL_PASSWORD='secret'), \
                patch.object(auth.smtplib, 'SMTP', side_effect=TimeoutError) as smtp, \
                self.assertLogs(auth.logger, 'ERROR'):
            response = self.client.post('/login', data={'email': self.email, 'password': 'password'})
        smtp.assert_called_once_with(auth.MAIL_HOST, auth.MAIL_PORT, timeout=10)
        self.assertEqual(response.status_code, 503)
        self.assertFalse(auth.coupon_store)
        self.assertIsNone(self.client.get_cookie('coupon'))
        self.assertEqual(self.client.get('/login').status_code, 200)

    def test_reset_request_hides_account_existence_and_drops_undelivered_links(self):
        with patch.object(auth, 'send_reset_password_email', return_value=False) as send:
            known = self.client.post('/reset_password_request', data={'email': self.email})
            unknown = self.client.post('/reset_password_request', data={'email': 'unknown@example.com'})
        self.assertEqual(known.status_code, 200)
        self.assertEqual((known.status_code, known.data), (unknown.status_code, unknown.data))
        send.assert_called_once()
        self.assertFalse(auth.reset_password_tokens)

    def test_logout_recovers_from_an_already_revoked_session(self):
        self.client.set_cookie("logged_in", "revoked")
        response = self.client.get("/logout")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.location, "/login")
        self.assertIsNone(self.client.get_cookie("logged_in"))

    def test_logout_clears_session_and_cookie(self):
        self.issue_credentials('test', self.email)
        self.client.set_cookie('logged_in', 'test')
        response = self.client.get('/logout')
        self.assertEqual(response.location, '/login')
        self.assertIsNone(auth.get_session('test'))
        self.assertIsNone(self.client.get_cookie('logged_in'))

    def test_expired_reset_link_is_rejected_before_cleanup(self):
        token = self.issue_credentials('test', self.email)
        self.now.return_value += auth.PASSWORD_RESET_TOKEN_EXPIRY_SECONDS
        self.assertEqual(self.client.get('/reset_password/' + token).status_code, 400)
        self.assertFalse(auth.reset_password_tokens)

    def test_password_change_requires_strong_password_and_revokes_prior_credentials(self):
        url = '/reset_password/' + self.issue_credentials('test', self.email)
        other_token = self.issue_credentials('other', self.email)
        self.assertEqual(self.client.get(url).status_code, 200)
        self.assertEqual(self.client.post(url, data={'password': 'weakpassword'}).status_code, 400)
        self.assertIsNotNone(auth.get_session('test'))
        data = {'password': 'NewPassword1!'}
        self.assertEqual(self.client.post(url, data=data).status_code, 302)
        self.assertIsNotNone(auth.authenticate_user(auth.get_users_from_csv(), self.email, data['password']))
        self.assertFalse(auth.session_store)
        self.assertFalse(auth.coupon_store)
        self.assertIsNone(auth.find_reset_token(other_token))
        self.assertEqual(self.client.post(url, data=data).status_code, 400)

    def test_reset_cannot_overwrite_a_concurrent_password_change(self):
        url = '/reset_password/' + self.issue_credentials('test', self.email)

        def finish_other_reset(password, email):
            auth.update_user_password(email, 'first-change')
            return 'second-change'

        with patch.object(auth, 'hash_password', side_effect=finish_other_reset):
            self.assertEqual(self.client.post(url, data={'password': 'NewPassword1!'}).status_code, 400)
        self.assertEqual(auth.get_users_from_csv()[0]['hashed_password'], 'first-change')

    def test_failed_password_write_keeps_existing_credentials_and_link(self):
        token = self.issue_credentials('test', self.email)
        with patch.object(auth, 'save_accounts', side_effect=OSError), self.assertLogs(auth.logger, 'ERROR'):
            response = self.client.post('/reset_password/' + token, data={'password': 'NewPassword1!'})
        self.assertEqual(response.status_code, 503)
        self.assertIsNotNone(auth.find_reset_token(token))
        self.assertIsNotNone(auth.get_session('test'))
        self.assertEqual(auth.get_users_from_csv()[0]['hashed_password'], 'initial')

    def test_revocation_is_scoped_to_the_changed_account(self):
        token = self.issue_credentials('first', self.email)
        other = self.issue_credentials('second', 'other@example.com')
        auth.revoke_user_credentials(self.email)
        self.assertIsNone(auth.get_session('first'))
        self.assertIsNone(auth.get_verification_coupon('first'))
        self.assertIsNone(auth.find_reset_token(token))
        self.assertIsNotNone(auth.get_session('second'))
        self.assertIsNotNone(auth.get_verification_coupon('second'))
        self.assertIsNotNone(auth.find_reset_token(other))

    def test_cleanup_removes_abandoned_credentials(self):
        self.issue_credentials('old', self.email)
        self.now.return_value += auth.SESSION_LIFETIME_SECONDS
        self.issue_credentials('new', self.email)
        auth.purge_expired_credentials()
        self.assertEqual(list(auth.session_store), ['new'])
        self.assertEqual([item['coupon_cookie'] for item in auth.coupon_store], ['new'])
        self.assertEqual(len(auth.reset_password_tokens), 1)
