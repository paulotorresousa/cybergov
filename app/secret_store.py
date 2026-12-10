"""Read bounded runtime secrets from Docker-mounted files only."""
from pathlib import Path
import re


SECRET_DIRECTORY = Path('/run/secrets')
SECRET_NAME = re.compile(r'[a-z][a-z0-9_]{1,63}')


class SecretError(RuntimeError):
    pass


def read_secret(name, required=True, maximum=4096):
    if not SECRET_NAME.fullmatch(str(name)):
        raise SecretError('invalid_secret_name')
    path = SECRET_DIRECTORY / name
    try:
        with path.open('rb') as stream:
            raw = stream.read(maximum + 1)
    except FileNotFoundError:
        if required:
            raise SecretError(f'{name}_missing') from None
        return ''
    except OSError:
        raise SecretError(f'{name}_unreadable') from None
    if len(raw) > maximum:
        raise SecretError(f'{name}_too_large')
    raw = raw.rstrip(b'\r\n')
    if b'\x00' in raw or b'\n' in raw or b'\r' in raw:
        raise SecretError(f'{name}_invalid')
    try:
        value = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise SecretError(f'{name}_invalid') from None
    if required and not value:
        raise SecretError(f'{name}_empty')
    return value
