import hashlib
import hmac


class User:

    def __init__(self, username: str, password_hash: str, is_active: bool = True):
        self.username = username
        self.password_hash = password_hash
        self.is_active = is_active

    @staticmethod
    def hash_password(password: str) -> str:
        """Допоміжний метод: повертає SHA-256 хеш пароля."""
        return hashlib.sha256(password.encode("utf-8")).hexdigest()

    def verify_password(self, password: str) -> bool:
        """Приймає пароль і порівнює його хеш з password_hash."""
        return hmac.compare_digest(
            self.hash_password(password),
            self.password_hash
        )

    def __repr__(self) -> str:
        return f"User(username={self.username!r}, is_active={self.is_active})"


if __name__ == "__main__":

    user = User("ivan", User.hash_password("secret123"))

    print(user)

    print(user.verify_password("secret123"))  # True
    print(user.verify_password("wrong"))      # False