from getpass import getpass

from django.core.management.base import BaseCommand, CommandError

from app.views import _sql_connection


class Command(BaseCommand):
    help = 'Reset a database user password using the hash format required by dbo.sp_level2.'

    def add_arguments(self, parser):
        parser.add_argument('username', help='Username whose password should be reset')

    def handle(self, *args, **options):
        username = options['username'].strip()
        if not username:
            raise CommandError('Username cannot be empty.')

        password = getpass('New password: ')
        confirmation = getpass('Confirm new password: ')
        if not password:
            raise CommandError('Password cannot be empty.')
        if password != confirmation:
            raise CommandError('Passwords do not match.')

        try:
            with _sql_connection() as connection:
                cursor = connection.cursor()
                cursor.execute(
                    '''UPDATE dbo.users
                       SET password_hash = CONVERT(
                           VARCHAR(64),
                           HASHBYTES('SHA2_256', CONVERT(VARCHAR(255), ?)),
                           2
                       )
                       WHERE username=?''',
                    (password, username),
                )
                if cursor.rowcount != 1:
                    connection.rollback()
                    raise CommandError(
                        'Expected exactly one matching account; no password was changed.'
                    )
                connection.commit()
        except CommandError:
            raise
        except Exception as exc:
            raise CommandError(f'Could not reset the password: {exc}') from exc

        self.stdout.write(self.style.SUCCESS(f'Password reset successfully for {username}.'))
