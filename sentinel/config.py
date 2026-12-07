
import os

from dotenv import load_dotenv


def get_api_key() -> str:
    load_dotenv()

    api_key = os.getenv("OPENAI_API_KEY")

    if not api_key or not api_key.strip():
        raise ValueError("OPENAI_API_KEY is not configured")

    return api_key


def get_model() -> str:
    load_dotenv()

    return os.getenv("OPENAI_MODEL", "gpt-4.1-mini")
