import os
API_KEY = "sk_test_123456789"
DATABASE_PASSWORD = "super_secret_password"
SAFE_API_KEY = os.getenv("API_KEY")

PASSWORD = None
API_KEY_EMPTY = ""

DEBUG = True

TOKEN = "example"
PASSWORD_EXAMPLE = "changeme"
API_KEY_DUMMY = "dummy"

def connect_database():
    print("Connecting to database...")