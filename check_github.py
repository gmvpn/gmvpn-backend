import requests
from app.config import Settings

settings = Settings.from_env()

response = requests.get(
    "https://api.github.com/search/code",
    params={"q": "vless"},
    headers={
        "Authorization": f"Bearer {settings.github_token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "telegram-config-collector",
    },
    timeout=20,
)

print("Status:", response.status_code)
print("Response:", response.text[:500])