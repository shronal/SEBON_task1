import hashlib
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

try:
    import pyodbc
except ImportError as exc:
    pyodbc = None
    _PYODBC_IMPORT_ERROR = exc
else:
    _PYODBC_IMPORT_ERROR = None

_DATABASE_EXCEPTIONS = (
    *((pyodbc.Error,) if pyodbc is not None else ()),
    RuntimeError,
)
from django.conf import settings
from django.shortcuts import redirect, render
from django.http import JsonResponse


def _sql_connection():
    if pyodbc is None:
        raise RuntimeError(
            'The SQL Server driver pyodbc could not be loaded. '
            'Check with your administrator that the application-control policy '
            'allows the installed pyodbc binary.'
        ) from _PYODBC_IMPORT_ERROR

    driver = settings.SQL_DRIVER
    if not driver:
        available = set(pyodbc.drivers())
        for candidate in ('ODBC Driver 18 for SQL Server', 'ODBC Driver 17 for SQL Server', 'SQL Server'):
            if candidate in available:
                driver = candidate
                break
    if not driver:
        raise RuntimeError('No SQL Server ODBC driver is installed.')

    connection_string = (
        f'DRIVER={{{driver}}};'
        f'SERVER={settings.SQL_SERVER},{settings.SQL_PORT};'
        f'DATABASE={settings.SQL_DATABASE};'
    )
    if settings.SQL_USER:
        connection_string += f'UID={settings.SQL_USER};PWD={settings.SQL_PASSWORD or ""};'
    else:
        connection_string += 'Trusted_Connection=yes;'

    if '18 for SQL Server' in driver:
        connection_string += 'Encrypt=yes;TrustServerCertificate=yes;'

    return pyodbc.connect(connection_string, timeout=5)


def _row_dict(cursor, row):
    if not row:
        return None
    names = [column[0] for column in cursor.description]
    return dict(zip(names, row))


def login_view(request):
    context = {}

    if request.method == 'GET':
        request.session.pop('otp_result', None)
        request.session.pop('login_success', None)
        request.session.pop('homepage_result', None)
        request.session.pop('otp_verified', None)

    if request.method == 'POST':
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '')

        try:
            with _sql_connection() as connection:
                cursor = connection.cursor()
                cursor.execute(
                    'EXEC dbo.sp_level2 @username=?, @password=?',
                    (username, password),
                )

                row = cursor.fetchone()
                if row:
                    column_names = [column[0] for column in cursor.description]
                    sp_result = dict(zip(column_names, row))

                    if sp_result.get('is_authenticated') == 1:
                        cursor.execute(
                            'EXEC dbo.sp_GenerateOTP @UserID=?, @Digits=6',
                            (sp_result['user_id'],),
                        )
                        otp_row = cursor.fetchone()

                        if otp_row:
                            otp_columns = [column[0] for column in cursor.description]
                            otp_result = dict(zip(otp_columns, otp_row))
                        else:
                            otp_result = {}

                        serialized_result = {
                            'message': sp_result['message'],
                            'username': username,
                            'user_id': sp_result['user_id'],
                        }
                        for name, value in otp_result.items():
                            serialized_result[name] = (
                                value.isoformat() if hasattr(value, 'isoformat') else value
                            )

                        request.session['otp_result'] = serialized_result
                        request.session['login_success'] = True
                        return redirect('otp')

                    context['sp_result'] = sp_result
        except _DATABASE_EXCEPTIONS as exc:
            context['sp_error'] = str(exc)

    return render(request, 'login.html', context)


def otp_view(request):
    if not request.session.get('login_success'):
        return redirect('login')

    otp_result = request.session.get('otp_result', {})
    context = {'otp_result': otp_result}

    if request.method == 'POST':
        entered_otp = request.POST.get('otp', '').strip()

        try:
            with _sql_connection() as connection:
                cursor = connection.cursor()
                cursor.execute(
                    'EXEC dbo.level4 @UserID=?, @OTP=?',
                    (otp_result.get('user_id'), entered_otp),
                )

                row = cursor.fetchone()
                if row:
                    column_names = [column[0] for column in cursor.description]
                    verification_result = dict(zip(column_names, row))

                    if verification_result.get('is_verified') == 1:
                        request.session['homepage_result'] = verification_result
                        request.session['otp_verified'] = True
                        return redirect('dashboard')

                    context['verification_result'] = verification_result
        except _DATABASE_EXCEPTIONS as exc:
            context['verification_error'] = str(exc)

    return render(request, 'otp.html', context)


def dashboard_view(request):
    if not request.session.get('otp_verified'):
        return redirect('login')

    otp_result = request.session.get('otp_result', {})

    with _sql_connection() as role_connection:
        role_cursor = role_connection.cursor()
        role_cursor.execute(
            '''SELECT r.role_name
               FROM dbo.users u
               JOIN dbo.user_role r ON r.role_id=u.role_id
               WHERE u.user_id=?''',
            (otp_result.get('user_id'),),
        )
        role_row = role_cursor.fetchone()

    current_role = role_row[0].strip() if role_row and role_row[0] else ''
    is_admin = current_role.lower() == 'admin'

    context = {
        'homepage_result': request.session.get('homepage_result', {}),
        'otp_result': otp_result,
        'current_role': current_role,
        'is_admin': is_admin,
        'message': None,
        'message_type': 'error',
    }

    if request.method == 'POST':
        action = request.POST.get('action')

        try:
            with _sql_connection() as connection:
                cursor = connection.cursor()

                if action == 'add_user':
                    if not is_admin:
                        context['message'] = 'Only an administrator can insert users.'
                    else:
                        username = request.POST.get('username', '').strip()
                        password = request.POST.get('password', '')
                        role_id = request.POST.get('role_id', '').strip()
                        is_active = 1 if request.POST.get('is_active') == '1' else 0

                        if not username or not password or not role_id:
                            context['message'] = 'Username, password, and role are required.'
                        else:
                            password_hash = hashlib.sha256(password.encode('utf-8')).hexdigest().upper()
                            cursor.execute(
                                '''INSERT INTO dbo.users
                                   (username, password_hash, role_id, is_active, created_at)
                                   VALUES (?, ?, ?, ?, SYSUTCDATETIME())''',
                                (username, password_hash, int(role_id), is_active),
                            )
                            connection.commit()
                            context['message'] = 'User inserted successfully.'
                            context['message_type'] = 'success'

                elif action == 'update_user':
                    if not is_admin:
                        context['message'] = 'Only an administrator can update users.'
                        
                    else:
                        user_id = int(request.POST.get('user_id'))
                        username = request.POST.get('username', '').strip()
                        role_id = request.POST.get('role_id', '').strip()
                        password = request.POST.get('password', '')
                        is_active = 1 if request.POST.get('is_active') == '1' else 0

                        if password:
                            password_hash = hashlib.sha256(password.encode('utf-8')).hexdigest().upper()
                            cursor.execute(
                                '''UPDATE dbo.users
                                   SET username=?, password_hash=?, role_id=?, is_active=?
                                   WHERE user_id=?''',
                                (username, password_hash, int(role_id), is_active, user_id),
                            )
                        else:
                            cursor.execute(
                                '''UPDATE dbo.users
                                   SET username=?, role_id=?, is_active=?
                                   WHERE user_id=?''',
                                (username, int(role_id), is_active, user_id),
                            )
                        connection.commit()
                        context['message'] = 'User updated successfully.'
                        context['message_type'] = 'success'

                elif action == 'delete_user':
                    if not is_admin:
                        context['message'] = 'Only an administrator can delete users.'
                    else:
                        user_id = int(request.POST.get('user_id'))
                        cursor.execute('DELETE FROM dbo.users WHERE user_id=?', (user_id,))
                        connection.commit()
                        context['message'] = 'User deleted successfully.'
                        context['message_type'] = 'success'

                elif action == 'generate_receipt':
                    user_id = int(request.POST.get('receipt_user_id'))
                    fiscal_year_id = int(request.POST.get('fiscal_year_id'))
                    participant_id = int(request.POST.get('market_participants_id'))
                    income_heading_id = int(request.POST.get('income_heading_id'))
                    bank_id = int(request.POST.get('bank_id'))
                    cheque = request.POST.get('cheque', '').strip() or None
                    amount = request.POST.get('amount', '').strip()

                    cursor.execute('SELECT 1 FROM dbo.users WHERE user_id=?', (user_id,))
                    if not cursor.fetchone():
                        context['message'] = 'User ID does not exist.'
                    else:
                        cursor.execute(
                            'SELECT COALESCE(MAX(receipt_number), 0) + 1 FROM dbo.receipts WHERE fiscal_year_id=?',
                            (fiscal_year_id,),
                        )
                        receipt_number = cursor.fetchone()[0]
                        cursor.execute(
                            '''INSERT INTO dbo.receipts
                               (receipt_number, fiscal_year_id, market_participants_id,
                                income_heading_id, bank_id, cheque, amount, user_id,
                                receipt_date_and_time, created_by)
                               VALUES (?, ?, ?, ?, ?, ?, ?, ?, SYSUTCDATETIME(), ?)''',
                            (receipt_number, fiscal_year_id, participant_id,
                             income_heading_id, bank_id, cheque, amount, user_id,
                             otp_result.get('user_id') or user_id),
                        )
                        connection.commit()
                        context['message'] = f'Receipt generated: {receipt_number}'
                        context['message_type'] = 'success'

        except (ValueError,) + _DATABASE_EXCEPTIONS as exc:
            context['message'] = str(exc)

    with _sql_connection() as connection:
        cursor = connection.cursor()

        cursor.execute('''SELECT u.user_id, u.username, u.password_hash,
                                r.role_name, u.is_active, u.created_at, u.last_login,
                                u.role_id
                          FROM dbo.users u
                          LEFT JOIN dbo.user_role r ON r.role_id=u.role_id
                          ORDER BY u.user_id''')
        user_columns = [column[0] for column in cursor.description]
        context['users'] = [dict(zip(user_columns, row)) for row in cursor.fetchall()]

        cursor.execute('SELECT role_id, role_name FROM dbo.user_role ORDER BY role_id')
        role_columns = [column[0] for column in cursor.description]
        context['roles'] = [dict(zip(role_columns, row)) for row in cursor.fetchall()]

        for table_name, context_name in (
            ('fiscal_years', 'fiscal_years'),
            ('market_participants', 'participants'),
            ('income_headings', 'income_headings'),
            ('banks', 'banks'),
        ):
            cursor.execute(f'SELECT * FROM dbo.{table_name}')
            names = [column[0] for column in cursor.description]
            context[context_name] = [dict(zip(names, row)) for row in cursor.fetchall()]

        receipt_user_id = request.POST.get('receipt_user_id') if request.method == 'POST' else request.GET.get('user_id')
        if receipt_user_id:
            cursor.execute(
                '''SELECT r.receipt_id,
                          CONCAT(f.fiscal_year_name, ' - ', r.receipt_number) AS Receipt_no,
                          r.receipt_date_and_time, mp.market_participants_name,
                          ih.income_headings_name, b.bank_fullname, r.cheque,
                          r.amount, u.username
                   FROM dbo.receipts r
                   LEFT JOIN dbo.fiscal_years f ON r.fiscal_year_id=f.fiscal_year_id
                   LEFT JOIN dbo.market_participants mp ON r.market_participants_id=mp.market_participants_id
                   LEFT JOIN dbo.income_headings ih ON r.income_heading_id=ih.income_heading_id
                   LEFT JOIN dbo.banks b ON r.bank_id=b.bank_id
                   LEFT JOIN dbo.users u ON r.user_id=u.user_id
                   WHERE r.user_id=?
                   ORDER BY r.receipt_id DESC''',
                (int(receipt_user_id),),
            )
        else:
            cursor.execute(
                '''SELECT r.receipt_id,
                          CONCAT(f.fiscal_year_name, ' - ', r.receipt_number) AS Receipt_no,
                          r.receipt_date_and_time, mp.market_participants_name,
                          ih.income_headings_name, b.bank_fullname, r.cheque,
                          r.amount, u.username
                   FROM dbo.receipts r
                   LEFT JOIN dbo.fiscal_years f ON r.fiscal_year_id=f.fiscal_year_id
                   LEFT JOIN dbo.market_participants mp ON r.market_participants_id=mp.market_participants_id
                   LEFT JOIN dbo.income_headings ih ON r.income_heading_id=ih.income_heading_id
                   LEFT JOIN dbo.banks b ON r.bank_id=b.bank_id
                   LEFT JOIN dbo.users u ON r.user_id=u.user_id
                   ORDER BY r.receipt_id DESC'''
            )

        receipt_names = [column[0] for column in cursor.description]
        context['receipts'] = [dict(zip(receipt_names, row)) for row in cursor.fetchall()]

    return render(request, 'dashboard.html', context)


def print_receipt_view(request, receipt_id):
    if not request.session.get('otp_verified'):
        return redirect('login')

    with _sql_connection() as connection:
        cursor = connection.cursor()
        cursor.execute(
            '''SELECT r.receipt_id,
                      CONCAT(f.fiscal_year_name, ' - ', r.receipt_number) AS Receipt_no,
                      r.receipt_number, f.fiscal_year_name,
                      r.receipt_date_and_time, mp.market_participants_name,
                      ih.income_headings_name, b.bank_fullname, r.cheque,
                      r.amount, u.username, mpc.cat_name,
                      r.user_id, r.created_by
               FROM dbo.receipts r
               LEFT JOIN dbo.fiscal_years f ON r.fiscal_year_id=f.fiscal_year_id
               LEFT JOIN dbo.market_participants mp ON r.market_participants_id=mp.market_participants_id
               LEFT JOIN dbo.market_participants_categories mpc ON mp.category_id=mpc.cat_id
               LEFT JOIN dbo.income_headings ih ON r.income_heading_id=ih.income_heading_id
               LEFT JOIN dbo.banks b ON r.bank_id=b.bank_id
               LEFT JOIN dbo.users u ON r.user_id=u.user_id
               WHERE r.receipt_id=?''',
            (receipt_id,),
        )
        row = cursor.fetchone()

    if not row:
        return redirect('dashboard')

    names = [column[0] for column in cursor.description]
    receipt = dict(zip(names, row))

    # Convert the amount to words
    amount_in_words_text = amount_in_words(receipt.get('amount'))

    return render(request, 'print_receipt.html', {
        'receipt': receipt,
        'amount_in_words': amount_in_words_text,
    })

def convert_decimal_to_words(amount):
    # This is a placeholder for the conversion logic
    # You can use a library or implement your own logic here
    return str(amount)  # Replace this with the actual conversion logic

def amount_in_words(amount):
    try:
        value = Decimal(str(amount))
    except (InvalidOperation, ValueError, TypeError):
        return ''

    if value == 0:
        return 'Zero Rupees only'

    whole = int(value)
    paise = int(((value - Decimal(whole)) * 100).quantize(Decimal('1'), rounding=ROUND_HALF_UP))

    ones = (
        'Zero', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven', 'Eight', 'Nine',
        'Ten', 'Eleven', 'Twelve', 'Thirteen', 'Fourteen', 'Fifteen', 'Sixteen',
        'Seventeen', 'Eighteen', 'Nineteen'
    )
    tens = ('', '', 'Twenty', 'Thirty', 'Forty', 'Fifty', 'Sixty', 'Seventy', 'Eighty', 'Ninety')

    def under_thousand(number):
        words = []
        if number >= 100:
            words.append(f'{ones[number // 100]} Hundred')
            number %= 100
        if number >= 20:
            words.append(tens[number // 10])
            if number % 10:
                words.append(ones[number % 10])
        elif number:
            words.append(ones[number])
        return ' '.join(words)

    groups = (
        (10**7, 'Crore'),
        (10**5, 'Lakh'),
        (10**3, 'Thousand'),
        (1, ''),
    )
    parts = []
    remaining = whole
    for divisor, label in groups:
        quantity, remaining = divmod(remaining, divisor)
        if quantity:
            words = under_thousand(quantity) if divisor == 1 else under_thousand(quantity)
            parts.append(f'{words} {label}'.strip())

    result = ' '.join(parts) + ' Rupees'
    if paise:
        result += f' and {under_thousand(paise)} Paise'
    return result + ' only'

def policy_view(request):
    if not request.session.get('otp_verified'):
        return redirect('login')

    otp_result = request.session.get('otp_result', {})

    with _sql_connection() as role_connection:
        role_cursor = role_connection.cursor()
        role_cursor.execute(
            '''SELECT r.role_name
               FROM dbo.users u
               JOIN dbo.user_role r ON r.role_id=u.role_id
               WHERE u.user_id=?''',
            (otp_result.get('user_id'),),
        )
        role_row = role_cursor.fetchone()

    current_role = role_row[0].strip() if role_row and role_row[0] else ''
    is_admin = current_role.lower() == 'admin'

    context = {
        'otp_result': otp_result,
        'current_role': current_role,
        'is_admin': is_admin,
        'message': None,
        'message_type': 'error',
    }

    if request.method == 'POST':
        action = request.POST.get('action')

        try:
            if action == 'add_progress_detail':
                activity_id = int(request.POST.get('policy_activity_id'))
                status_id = int(request.POST.get('policy_progress_status_id'))
                user_id = int(otp_result.get('user_id'))
                progress_detail = request.POST.get('policy_progress_detail_desc', '').strip()

                if not progress_detail:
                    context['message'] = 'Progress details are required.'
                else:
                    with _sql_connection() as connection:
                        cursor = connection.cursor()
                        cursor.execute(
                            'SELECT 1 FROM dbo.policy_activity WHERE policy_acticity_id=?',
                            (activity_id,),
                        )
                        if not cursor.fetchone():
                            context['message'] = 'The selected policy activity was not found.'
                        else:
                            cursor.execute(
                                'SELECT 1 FROM dbo.policy_progress_status WHERE policy_progress_ststus_id=?',
                                (status_id,),
                            )
                            if not cursor.fetchone():
                                context['message'] = 'Select a valid progress status.'
                            else:
                                cursor.execute(
                                    '''SELECT TOP (1) policy_progress_detail_id
                                       FROM dbo.policy_progress_detail
                                       WHERE policy_activity_id=?
                                       ORDER BY policy_progress_detail_id DESC''',
                                    (activity_id,),
                                )
                                existing_progress = cursor.fetchone()
                                progress_detail_id = (
                                    existing_progress[0] if existing_progress else None
                                )

                                cursor.execute(
                                    '''EXEC dbo.sp_UpsertPolicyProgressDetail
                                       @policy_progress_detail_id=?,
                                       @policy_progress_detail_desc=?,
                                       @policy_activity_id=?,
                                       @users_id=?,
                                       @policy_progress_status_id=?''',
                                    (progress_detail_id, progress_detail, activity_id,
                                     user_id, status_id),
                                )
                                context['message'] = (
                                    'Progress updated successfully.'
                                    if progress_detail_id is not None
                                    else 'Progress added successfully.'
                                )
                                context['message_type'] = 'success'
            elif action not in ('add_policy_activity', 'update_policy_activity'):
                context['message'] = 'Invalid policy activity action.'
            elif not is_admin:
                context['message'] = 'Only an administrator can manage policy activities.'
            else:
                fiscal_year_id = int(request.POST.get('policy_fiscal_year_id'))
                policy_id = int(request.POST.get('policy_policy_id'))
                priority_id = int(request.POST.get('policy_priority_id'))
                program_id = int(request.POST.get('policy_program_id'))
                department_id = int(request.POST.get('policy_department_id'))
                deadline_id = int(request.POST.get('policy_deadline_id'))
                activity_name = request.POST.get('policy_activity_name', '').strip()

                if not activity_name:
                    context['message'] = 'Activity name is required.'
                else:
                    with _sql_connection() as connection:
                        cursor = connection.cursor()
                        if action == 'add_policy_activity':
                            cursor.execute(
                                '''INSERT INTO dbo.policy_activity
                                   (policy_fiscal_year_id, policy_policy_id,
                                    policy_priority_id, policy_program_id,
                                    policy_department_id, policy_deadline_id,
                                    policy_activity_name)
                                   VALUES (?, ?, ?, ?, ?, ?, ?)''',
                                (fiscal_year_id, policy_id, priority_id,
                                 program_id, department_id, deadline_id,
                                 activity_name),
                            )
                            context['message'] = 'Policy activity added successfully.'
                        else:
                            activity_id = int(request.POST.get('policy_acticity_id'))
                            cursor.execute(
                                '''UPDATE dbo.policy_activity
                                   SET policy_fiscal_year_id=?, policy_policy_id=?,
                                       policy_priority_id=?, policy_program_id=?,
                                       policy_department_id=?, policy_deadline_id=?,
                                       policy_activity_name=?
                                   WHERE policy_acticity_id=?''',
                                (fiscal_year_id, policy_id, priority_id,
                                 program_id, department_id, deadline_id,
                                 activity_name, activity_id),
                            )
                            context['message'] = 'Policy activity updated successfully.'

                        connection.commit()
                        context['message_type'] = 'success'

        except (ValueError, TypeError) + _DATABASE_EXCEPTIONS as exc:
            context['message'] = str(exc)

    with _sql_connection() as connection:
        cursor = connection.cursor()

        dropdown_tables = (
            ('policy_fiscal_year', 'policy_fiscal_year_id', 'policy_fiscal_year_name', 'policy_fiscal_years'),
            ('policy_policy', 'policy_policy_id', 'policy_policy_name', 'policies'),
            ('policy_priority', 'policy_priority_id', 'policy_priority_name', 'priorities'),
            ('policy_program', 'policy_program_id', 'policy_program_name', 'programs'),
            ('policy_department', 'policy_department_id', 'policy_department_name', 'departments'),
            ('policy_deadline', 'policy_deadline_id', 'policy_deadline_name', 'deadlines'),
        )
        for table_name, id_column, name_column, context_name in dropdown_tables:
            cursor.execute(
                f'SELECT {id_column}, {name_column} FROM dbo.{table_name} ORDER BY {name_column}'
            )
            rows = cursor.fetchall()
            context[context_name] = [
                {id_column: row[0], name_column: row[1]}
                for row in rows
            ]

        cursor.execute(
            '''SELECT policy_progress_ststus_id, policy_progress_status_name
               FROM dbo.policy_progress_status
               ORDER BY policy_progress_ststus_id'''
        )
        context['progress_statuses'] = [
            {
                'policy_progress_ststus_id': row[0],
                'policy_progress_status_name': row[1],
            }
            for row in cursor.fetchall()
        ]

        cursor.execute(
            '''SELECT a.policy_acticity_id,
                      a.policy_fiscal_year_id, fy.policy_fiscal_year_name,
                      a.policy_policy_id, p.policy_policy_name,
                      a.policy_priority_id, pr.policy_priority_name,
                      a.policy_program_id, pg.policy_program_name,
                      a.policy_department_id, d.policy_department_name,
                      a.policy_deadline_id, dl.policy_deadline_name,
                      dl.policy_deadline_date, a.policy_activity_name
               FROM dbo.policy_activity a
               LEFT JOIN dbo.policy_fiscal_year fy
                 ON fy.policy_fiscal_year_id=a.policy_fiscal_year_id
               LEFT JOIN dbo.policy_policy p
                 ON p.policy_policy_id=a.policy_policy_id
               LEFT JOIN dbo.policy_priority pr
                 ON pr.policy_priority_id=a.policy_priority_id
               LEFT JOIN dbo.policy_program pg
                 ON pg.policy_program_id=a.policy_program_id
               LEFT JOIN dbo.policy_department d
                 ON d.policy_department_id=a.policy_department_id
               LEFT JOIN dbo.policy_deadline dl
                 ON dl.policy_deadline_id=a.policy_deadline_id
               ORDER BY a.policy_acticity_id DESC'''
        )
        names = [column[0] for column in cursor.description]
        context['policy_activities'] = [
            dict(zip(names, row)) for row in cursor.fetchall()
        ]

        cursor.execute(
            '''SELECT pd.policy_progress_detail_id,
                      pd.policy_activity_id,
                      pd.policy_progress_detail_desc,
                      pd.policy_progress_status_id,
                      ps.policy_progress_status_name,
                      pd.users_id,
                      u.username AS updated_by
               FROM dbo.policy_progress_detail pd
               LEFT JOIN dbo.policy_progress_status ps
                 ON ps.policy_progress_ststus_id=pd.policy_progress_status_id
               LEFT JOIN dbo.users u ON u.user_id=pd.users_id
               ORDER BY pd.policy_progress_detail_id DESC'''
        )
        progress_columns = [column[0] for column in cursor.description]
        progress_by_activity = {}
        for row in cursor.fetchall():
            progress = dict(zip(progress_columns, row))
            progress_by_activity.setdefault(progress['policy_activity_id'], []).append(progress)

        for activity in context['policy_activities']:
            activity['progress_details'] = progress_by_activity.get(
                activity['policy_acticity_id'], []
            )

        cursor.execute(
            '''SELECT al.policy_progress_detail_audit_log_id,
                      al.policy_progress_detail_id,
                      al.policy_progress_detail_desc,
                      al.policy_progress_status_id,
                      ps.policy_progress_status_name,
                      al.policy_activity_id,
                      a.policy_activity_name,
                      al.user_id,
                      u.username AS updated_by,
                      al.action_type,
                      al.action_at
               FROM dbo.policy_progress_detail_audit_log al
               LEFT JOIN dbo.policy_progress_status ps
                 ON ps.policy_progress_ststus_id=al.policy_progress_status_id
               LEFT JOIN dbo.policy_activity a
                 ON a.policy_acticity_id=al.policy_activity_id
               LEFT JOIN dbo.users u ON u.user_id=al.user_id
               ORDER BY al.action_at DESC,
                        al.policy_progress_detail_audit_log_id DESC'''
        )
        audit_columns = [column[0] for column in cursor.description]
        context['progress_audit_logs'] = [
            dict(zip(audit_columns, row)) for row in cursor.fetchall()
        ]

    return render(request, 'policy.html', context)

def policy_options_view(request):
    if not request.session.get('otp_verified'):
        return JsonResponse({'error': 'Authentication required'}, status=401)

    level = request.GET.get('level')

    try:
        parent_id = int(request.GET.get('parent_id', '0'))
    except (TypeError, ValueError):
        return JsonResponse({'error': 'Invalid parent ID'}, status=400)

    if level == 'policy':
        table = 'policy_policy'
        id_column = 'policy_policy_id'
        name_column = 'policy_policy_name'
        parent_column = 'policy_fiscal_year_id'
    elif level == 'priority':
        table = 'policy_priority'
        id_column = 'policy_priority_id'
        name_column = 'policy_priority_name'
        parent_column = 'policy_policy_id'
    elif level == 'program':
        table = 'policy_program'
        id_column = 'policy_program_id'
        name_column = 'policy_program_name'
        parent_column = 'policy_priority_id'
    else:
        return JsonResponse({'error': 'Invalid level'}, status=400)

    if not parent_id:
        return JsonResponse({'options': []})

    try:
        with _sql_connection() as connection:
            cursor = connection.cursor()
            cursor.execute(
                f'SELECT {id_column}, {name_column} FROM dbo.{table} '
                f'WHERE {parent_column}=? ORDER BY {name_column}',
                (parent_id,),
            )
            options = [
                {'id': row[0], 'name': row[1]}
                for row in cursor.fetchall()
            ]
    except _DATABASE_EXCEPTIONS as exc:
        return JsonResponse({'error': str(exc)}, status=500)

    return JsonResponse({'options': options})