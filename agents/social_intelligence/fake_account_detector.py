"""Rule-based fake-account indicators; designed for a future classifier swap."""

import re
import unicodedata


def _script_groups(value):
    groups = set()
    for character in value:
        if not character.isalpha():
            continue
        name = unicodedata.name(character, "")
        for group in ("LATIN", "CYRILLIC", "GREEK", "DEVANAGARI", "ARABIC"):
            if group in name:
                groups.add(group)
                break
    return groups


class FakeAccountDetector:
    def analyse(self, data):
        username = unicodedata.normalize("NFKC", str(data.get("username_or_url", "")).rsplit("/", 1)[-1].lstrip("@")).casefold()
        bio = str(data.get("bio", "")).strip()
        followers = int(data.get("followers") or 0)
        following = int(data.get("following") or 0)
        age_days = int(data.get("account_age_days") or 0)
        signals, score = [], 0
        if not bio:
            score += 15; signals.append("empty profile bio")
        if data.get("default_profile_picture"):
            score += 20; signals.append("default profile picture")
        if len(re.findall(r"\d", username)) >= 4 or len(re.findall(r"[^\w.]", username)) >= 2:
            score += 20; signals.append("username contains excessive numbers or special characters")
        scripts = _script_groups(username)
        if len(scripts) > 1:
            score += 15; signals.append("username mixes writing systems; independently verify the profile identity")
        if any(word in username for word in ("official", "support", "giveaway", "crypto", "helpdesk")):
            score += 15; signals.append("high-risk username wording")
        if followers and following / followers >= 10:
            score += 20; signals.append("unusual following-to-follower ratio")
        if age_days and age_days < 30:
            score += 15; signals.append("recently created account")
        return {"module": "Fake Account", "score": min(score, 100), "signals": signals, "category": "Fake Account"}
