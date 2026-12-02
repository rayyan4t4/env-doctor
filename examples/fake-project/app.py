# Example project with FAKE secrets only - never use real keys like this.
import requests

# FAKE example key - not a real credential, for testing env-doctor only
API_KEY = "sk-FAKE00000000000000000000000000"


def call_api():
    headers = {"Authorization": f"Bearer {API_KEY}"}
    return requests.get("https://example.com/api", headers=headers)
