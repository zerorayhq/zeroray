"""Creates issues in the private enquiries repository through the GitHub REST API (standard library only)."""
import json
import os
import urllib.error
import urllib.request

API = os.environ.get("GITHUB_API", "https://api.github.com")


def create_issue(title, body, labels):
    repo = os.environ.get("ENQUIRIES_REPO", "zerorayhq/enquiries")
    token = os.environ["GITHUB_TOKEN"]
    req = urllib.request.Request(
        f"{API}/repos/{repo}/issues",
        data=json.dumps({"title": title[:250], "body": body[:60000], "labels": labels}).encode(),
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "zeroray-enquiries",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.load(resp)["number"]
    except urllib.error.HTTPError as err:
        raise RuntimeError(f"GitHub API {err.code}: {err.read()[:300]!r}") from None


def fence(text):
    """Quotes untrusted text so Markdown in it cannot render as links, mentions or HTML."""
    text = text.replace("```", "'''")
    return "```text\n" + text + "\n```"
