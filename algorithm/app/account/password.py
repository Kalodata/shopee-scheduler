import hashlib


def password_digest(password: str) -> str:
    return hashlib.sha256(hashlib.md5(password.encode()).hexdigest().encode("ascii")).hexdigest()
