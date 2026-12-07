"""Integration example; replace the stub with your provider call."""
from promptshield import Guard
guard = Guard()
def call_model(user_text: str) -> str:
    return f"Safe demo response to: {user_text}"
def handle_chat(user_text: str) -> dict:
    return guard.protect(user_text, call_model)
