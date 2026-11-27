import os
from dotenv import load_dotenv
from openai import OpenAI

load_dotenv()
key = os.getenv("OPENAI_API_KEY")
if not key:
    raise RuntimeError("OPENAI_API_KEY is not set.")

client = OpenAI(api_key=key, timeout=15.0)
try:
    resp = client.embeddings.create(
        model="text-embedding-3-small",
        input="firewall policy push RADIUS authentication failure"
    )
    vec = resp.data[0].embedding
    print(f"EMBEDDINGS_OK: text-embedding-3-small returned vector of dim={len(vec)}")
except Exception as e:
    print(f"EMBEDDINGS_UNAVAILABLE: {type(e).__name__}: {e}")
