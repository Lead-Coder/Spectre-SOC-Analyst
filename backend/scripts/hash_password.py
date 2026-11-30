from getpass import getpass
from secrets import token_bytes

from app.core.auth import password_hash


if __name__ == "__main__":
    salt = token_bytes(16)
    print(f"{salt.hex()}:{password_hash(getpass('Password: '), salt)}")
