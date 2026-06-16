import os
from groq import Groq
from dotenv import load_dotenv

_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
load_dotenv(os.path.join(_PROJECT_ROOT, ".env"))

DEFAULT_MODEL = "llama-3.3-70b-versatile"


def get_groq_client() -> Groq:
    api_key = os.environ.get("GROQ_API_KEY")
    if not api_key:
        raise RuntimeError("GROQ_API_KEY not found in environment.")
    return Groq(api_key=api_key)


def ask_groq(system_prompt, user_prompt, model=DEFAULT_MODEL, temperature=0.3, max_tokens=600):
    client = get_groq_client()
    response = client.chat.completions.create(
        model=model,
        temperature=temperature,
        max_tokens=max_tokens,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    )
    return response.choices[0].message.content


if __name__ == "__main__":
    reply = ask_groq(
        system_prompt="You are a helpful assistant.",
        user_prompt="Reply with exactly: OK, Groq is connected.",
        max_tokens=20,
    )
    print(reply)
