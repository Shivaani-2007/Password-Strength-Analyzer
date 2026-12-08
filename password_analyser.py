import secrets
import string
import sqlite3
import hashlib
import sys
def generate_password():
    characters = string.ascii_letters + string.digits + "!@#$%^&*"

    password = []

    password.append(secrets.choice(string.ascii_uppercase))
    password.append(secrets.choice(string.ascii_lowercase))
    password.append(secrets.choice(string.digits))
    password.append(secrets.choice("!@#$%^&*"))

    for i in range(12):
        password.append(secrets.choice(characters))

    secrets.SystemRandom().shuffle(password)

    return "".join(password)
def create_database():
    conn = sqlite3.connect("password_history.db")

    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS password_history (
            username TEXT,
            salt TEXT,
            password_hash TEXT
        )
    """)

    conn.commit()
    conn.close()


def hash_password(password, salt):
    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        bytes.fromhex(salt),
        100000
    )

    return password_hash.hex()


def password_was_used(username, password):
    conn = sqlite3.connect("password_history.db")

    cursor = conn.cursor()

    cursor.execute(
        "SELECT salt, password_hash FROM password_history WHERE username = ?",
        (username,)
    )

    records = cursor.fetchall()

    conn.close()

    for salt, stored_hash in records:
        new_hash = hash_password(password, salt)

        if new_hash == stored_hash:
            return True

    return False


def save_password(username, password):
    salt = secrets.token_bytes(16).hex()

    password_hash = hash_password(password, salt)

    conn = sqlite3.connect("password_history.db")

    cursor = conn.cursor()

    cursor.execute(
        "INSERT INTO password_history VALUES (?, ?, ?)",
        (username, salt, password_hash)
    )

    conn.commit()
    conn.close()
create_database()
print("PASSWORD STRENGTH ANALYZER")
print("-------------------------")
username=input("Enter your username:")
password = input("Enter your password: ")
if password_was_used(username, password):
    print("This password has already been used!")
    print("Please choose a different password.")
    sys.exit()
length=len(password)
print("Password length:",length)
if length < 8:
    print("Password is too short.")
else:
    print("Password length is acceptable.")
print("\nChecking password complexity...")

has_upper = any(char.isupper() for char in password)
has_lower = any(char.islower() for char in password)
has_digit = any(char.isdigit() for char in password)
has_special = any(not char.isalnum() for char in password)

print("Contains uppercase:", has_upper)
print("Contains lowercase:", has_lower)
print("Contains numbers:", has_digit)
print("Contains special characters:", has_special)

print("\nCalculating password strength...")

score = 0

if length >= 12:
    score += 2
elif length >= 8:
    score += 1

if has_upper:
    score += 1

if has_lower:
    score += 1

if has_digit:
    score += 1

if has_special:
    score += 1

print("Password score:", score, "out of 6")

if score <= 2:
    print("Password Strength: WEAK")
elif score <= 4:
    print("Password Strength: MEDIUM")
else:
    print("Password Strength: STRONG")

print("\nSuggested Stronger Password Alternatives:")

for i in range(3):
    suggestion = generate_password()
    print(i + 1, ".", suggestion)

save_password(username, password)

print("\nPassword history updated successfully.")
