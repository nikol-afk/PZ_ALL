import hashlib
import hmac
from datetime import datetime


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
        return f"{self.__class__.__name__}(username={self.username!r}, is_active={self.is_active})"


class Administrator(User):
    """Адміністратор: має список дозволів і може керувати системою."""

    def __init__(
        self,
        username: str,
        password_hash: str,
        is_active: bool = True,
        permissions: list[str] | None = None
    ):
        super().__init__(username, password_hash, is_active)
        self.permissions = permissions if permissions is not None else []

    def add_permission(self, permission: str) -> None:
        """Додає дозвіл, якщо його ще немає."""
        if permission not in self.permissions:
            self.permissions.append(permission)

    def remove_permission(self, permission: str) -> None:
        """Видаляє дозвіл, якщо він є."""
        if permission in self.permissions:
            self.permissions.remove(permission)

    def has_permission(self, permission: str) -> bool:
        """Перевіряє, чи є в адміністратора певний дозвіл."""
        return permission in self.permissions


class RegularUser(User):
    """Звичайний користувач: зберігає дату останнього входу."""

    def __init__(
        self,
        username: str,
        password_hash: str,
        is_active: bool = True,
        last_login: datetime | None = None
    ):
        super().__init__(username, password_hash, is_active)
        self.last_login = last_login

    def update_last_login(self) -> None:
        """Оновлює дату останнього входу на поточну."""
        self.last_login = datetime.now()


class GuestUser(User):
    """Гість: має обмежені права доступу (лише перегляд)."""

    def __init__(
        self,
        username: str = "guest",
        password_hash: str = "",
        is_active: bool = True
    ):
        super().__init__(username, password_hash, is_active)
        self.access_level = "read_only"

    def verify_password(self, password: str) -> bool:
        """Гість не має пароля, тому вхід за паролем для нього неможливий."""
        return False


if __name__ == "__main__":

    # Створення адміністратора
    admin = Administrator(
        "admin",
        User.hash_password("admin123"),
        permissions=["delete_users"]
    )

    admin.add_permission("edit_settings")

    print(admin, admin.permissions)
    print(admin.has_permission("edit_settings"))  # True
    print(admin.verify_password("admin123"))      # True

    # Створення звичайного користувача
    user = RegularUser("ivan", User.hash_password("secret123"))

    print(user.last_login)  # None

    user.update_last_login()

    print(user.last_login is not None)  # True

    # Створення гостя
    guest = GuestUser()

    print(guest, guest.access_level)
    print(guest.verify_password("anything"))  # False