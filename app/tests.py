from datetime import datetime
from decimal import Decimal
from unittest.mock import patch

from django.template.loader import render_to_string
from django.test import TestCase


class _FakeCursor:
    def __init__(self, responses):
        self._responses = list(responses)
        self._current_rows = []
        self.description = []

    def execute(self, query, params=None):
        columns, rows = self._responses.pop(0)
        self.description = [(col,) for col in columns]
        self._current_rows = list(rows)

    def fetchone(self):
        return self._current_rows[0] if self._current_rows else None

    def fetchall(self):
        return list(self._current_rows)


class _FakeConnection:
    def __init__(self, responses):
        self._cursor = _FakeCursor(responses)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def cursor(self):
        return self._cursor

    def commit(self):
        pass


class PortalTemplateTests(TestCase):
    def test_login_page_is_available(self):
        response = self.client.get('/')
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Welcome back')
        html = response.content.decode('utf-8')
        self.assertIn('base.css', html)
        self.assertIn('login.css', html)
        self.assertLess(html.index('base.css'), html.index('login.css'))
        self.assertIn('csrfmiddlewaretoken', html)

    def test_otp_page_renders_with_base_and_login_css(self):
        session = self.client.session
        session['login_success'] = True
        session['otp_result'] = {'otp': '654321', 'username': 'alice', 'user_id': 7}
        session.save()

        response = self.client.get('/otp/')
        self.assertEqual(response.status_code, 200)
        html = response.content.decode('utf-8')
        self.assertIn('OTP Verification', html)
        self.assertIn('654321', html)
        self.assertIn('alice', html)
        self.assertLess(html.index('base.css'), html.index('login.css'))
        self.assertIn('csrfmiddlewaretoken', html)

    def test_dashboard_page_renders_sidebar_and_sections(self):
        session = self.client.session
        session['otp_verified'] = True
        session['otp_result'] = {'username': 'admin_user', 'user_id': 1}
        session['homepage_result'] = {'message': 'Verified'}
        session.save()

        role_conn = _FakeConnection([
            (['role_name'], [('admin',)]),
        ])
        data_conn = _FakeConnection([
            (
                ['user_id', 'username', 'password_hash', 'role_name', 'is_active', 'created_at', 'last_login', 'role_id'],
                [(1, 'admin_user', 'HASH', 'admin', 1, datetime(2026, 12, 1, 9, 30), None, 1)],
            ),
            (['role_id', 'role_name'], [(1, 'admin'), (2, 'staff')]),
            (['fiscal_year_id', 'fiscal_year_name'], [(1, '2082/83')]),
            (['market_participants_id', 'market_participants_name'], [(10, 'Nepal Stock Exchange')]),
            (['income_heading_id', 'income_headings_name'], [(20, 'Renewal Fee')]),
            (['bank_id', 'bank_fullname'], [(30, 'Rastriya Banijya Bank')]),
            (
                ['receipt_id', 'Receipt_no', 'receipt_date_and_time', 'market_participants_name', 'income_headings_name', 'bank_fullname', 'cheque', 'amount', 'username'],
                [(101, '2082/83 - 1', datetime(2026, 12, 15, 14, 15), 'Nepal Stock Exchange', 'Renewal Fee', 'Rastriya Banijya Bank', 'CHQ-100', Decimal('50000.00'), 'admin_user')],
            ),
        ])

        with patch('app.views._sql_connection', side_effect=[role_conn, data_conn]):
            response = self.client.get('/dashboard/')

        self.assertEqual(response.status_code, 200)
        html = response.content.decode('utf-8')
        self.assertIn('app-sidebar', html)
        self.assertIn('User Master', html)
        self.assertIn('Generate Receipt', html)
        self.assertIn('2082/83 - 1', html)
        self.assertIn('dashboard.css', html)
        self.assertNotIn('policy.css', html)
        self.assertLess(html.index('base.css'), html.index('dashboard.css'))

    def test_policy_page_renders_master_and_derived_records(self):
        session = self.client.session
        session['otp_verified'] = True
        session['otp_result'] = {'username': 'admin_user', 'user_id': 1}
        session.save()

        role_conn = _FakeConnection([
            (['role_name'], [('admin',)]),
        ])
        data_conn = _FakeConnection([
            (['policy_fiscal_year_id', 'policy_fiscal_year_name'], [(1, '2082/83')]),
            (['policy_policy_id', 'policy_policy_name'], [(2, 'Market Supervision Policy')]),
            (['policy_priority_id', 'policy_priority_name'], [(3, 'High Priority')]),
            (['policy_program_id', 'policy_program_name'], [(4, 'Digital Surveillance')]),
            (['policy_department_id', 'policy_department_name'], [(5, 'Regulation Dept')]),
            (['policy_deadline_id', 'policy_deadline_name'], [(6, 'Q4 2082/83')]),
            (['policy_progress_ststus_id', 'policy_progress_status_name'], [(1, 'Pending'), (2, 'In Progress'), (3, 'Completed')]),
            (
                [
                    'policy_acticity_id', 'policy_fiscal_year_id', 'policy_fiscal_year_name',
                    'policy_policy_id', 'policy_policy_name', 'policy_priority_id', 'policy_priority_name',
                    'policy_program_id', 'policy_program_name', 'policy_department_id', 'policy_department_name',
                    'policy_deadline_id', 'policy_deadline_name', 'policy_deadline_date', 'policy_activity_name',
                ],
                [(
                    11, 1, '2082/83', 2, 'Market Supervision Policy', 3, 'High Priority',
                    4, 'Digital Surveillance', 5, 'Regulation Dept', 6, 'Q4 2082/83',
                    None, 'Deploy Broker Compliance Portal',
                )],
            ),
            (
                [
                    'policy_progress_detail_id', 'policy_activity_id', 'policy_progress_detail_desc',
                    'policy_progress_status_id', 'policy_progress_status_name', 'users_id', 'updated_by',
                ],
                [(21, 11, 'Phase 1 UAT completed with broker feedback.', 2, 'In Progress', 1, 'admin_user')],
            ),
            (
                [
                    'policy_progress_detail_audit_log_id', 'policy_progress_detail_id',
                    'policy_progress_detail_desc', 'policy_progress_status_id', 'policy_progress_status_name',
                    'policy_activity_id', 'policy_activity_name', 'user_id', 'updated_by', 'action_type', 'action_at',
                ],
                [(
                    31, 21, 'Phase 1 UAT completed with broker feedback.', 2, 'In Progress',
                    11, 'Deploy Broker Compliance Portal', 1, 'admin_user', 'INSERT', datetime(2026, 12, 15, 11, 0),
                )],
            ),
        ])

        with patch('app.views._sql_connection', side_effect=[role_conn, data_conn]):
            response = self.client.get('/policy/')

        self.assertEqual(response.status_code, 200)
        html = response.content.decode('utf-8')
        self.assertIn('Policy Activity Management', html)
        self.assertIn('Deploy Broker Compliance Portal', html)
        self.assertIn('Derived records', html)
        self.assertIn('Phase 1 UAT completed with broker feedback.', html)
        self.assertIn('policy.css', html)
        self.assertNotIn('dashboard.css', html)
        self.assertLess(html.index('base.css'), html.index('policy.css'))

    def test_print_receipt_page_renders_with_receipt_css(self):
        session = self.client.session
        session['otp_verified'] = True
        session['otp_result'] = {'username': 'admin_user', 'user_id': 1}
        session.save()

        receipt_conn = _FakeConnection([
            (
                [
                    'receipt_id', 'Receipt_no', 'receipt_number', 'fiscal_year_name',
                    'receipt_date_and_time', 'market_participants_name', 'income_headings_name',
                    'bank_fullname', 'cheque', 'amount', 'username', 'cat_name', 'user_id', 'created_by',
                ],
                [(
                    101, '2082/83 - 1', 1, '2082/83', datetime(2026, 12, 15, 14, 15),
                    'Nepal Stock Exchange', 'Renewal Fee', 'Rastriya Banijya Bank',
                    'CHQ-100', Decimal('50000.00'), 'admin_user', 'Exchange', 1, 1,
                )],
            ),
        ])

        with patch('app.views._sql_connection', return_value=receipt_conn):
            response = self.client.get('/receipt/101/print/')

        self.assertEqual(response.status_code, 200)
        html = response.content.decode('utf-8')
        self.assertIn('SECURITIES BOARD OF NEPAL', html)
        self.assertIn('Fifty Thousand Rupees only', html)
        self.assertIn('receipt.css', html)
        self.assertLess(html.index('base.css'), html.index('receipt.css'))

    def test_homepage_template_renders(self):
        html = render_to_string(
            'homepage.html',
            {
                'homepage_result': {'message': 'OTP verified'},
                'otp_result': {'username': 'alice'},
            },
        )
        self.assertIn('Welcome', html)
        self.assertIn('alice', html)
        self.assertLess(html.index('base.css'), html.index('login.css'))
