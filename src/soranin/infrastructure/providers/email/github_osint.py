"""GitHub public API email & commit author correlation provider.

Audit summary:
- Tier: FREE (60 req/hour unauthenticated; optional free GITHUB_TOKEN increases to 5,000 req/hour).
- Signals: GitHub user search (`in:email`) and commit search (`author-email:`) returning items -> FOUND.
- Confidence: HIGH (exact email attribution in GitHub profile or commit object).
"""

from __future__ import annotations

import json
import time
from typing import Any

from soranin.domain.enums import (
    ConfidenceLevel,
    FindingCategory,
    ProviderStatus,
    ProviderTier,
    TargetType,
)
from soranin.domain.models import Finding, ProviderMetadata, ProviderResult
from soranin.domain.ports import ExecutionContext, SettingsPort
from soranin.domain.rules import sanitize_text
from soranin.domain.targets import EmailTarget, Target
from soranin.infrastructure.providers.base import make_result


class GitHubOsintProvider:
    """Correlates an email address against GitHub public profiles and commit history."""

    USERS_URL = "https://api.github.com/search/users"
    COMMITS_URL = "https://api.github.com/search/commits"

    metadata = ProviderMetadata(
        provider_id="email_github",
        display_name="GitHub (Users & Commits)",
        target_type=TargetType.EMAIL,
        tier=ProviderTier.FREE,
        description="Finds GitHub profiles and commit authors tied to the target email (optional GITHUB_TOKEN).",
    )

    def is_available(self, settings: SettingsPort) -> bool:
        del settings
        return True

    async def collect(self, target: Target, context: ExecutionContext) -> ProviderResult:
        start = time.perf_counter()
        if not isinstance(target, EmailTarget):
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error="Expected EmailTarget",
            )

        token = context.settings.get_secret("GITHUB_TOKEN")
        headers: dict[str, str] = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"

        email = target.canonical_email
        findings: list[Finding] = []
        pivots: list[str] = []
        seen_logins: set[str] = set()
        rate_limited = False

        # 1. Search users by email
        users_resp = await context.http_client.request(
            "GET",
            self.USERS_URL,
            params={"q": f"{email} in:email", "per_page": 5},
            headers=headers,
            use_cache=context.use_cache,
            cache_key=f"github_users:{email}",
            contains_secrets=bool(token),
        )
        if users_resp.status in {403, 429} and "rate limit" in users_resp.text.lower():
            rate_limited = True
        elif users_resp.ok:
            try:
                user_data = json.loads(users_resp.text)
                for item in (user_data.get("items", []) if isinstance(user_data, dict) else [])[:5]:
                    if not isinstance(item, dict):
                        continue
                    login = sanitize_text(str(item.get("login") or ""), 80)
                    html_url = str(item.get("html_url") or "").strip()
                    avatar_url = str(item.get("avatar_url") or "").strip()
                    if login and login not in seen_logins:
                        seen_logins.add(login)
                        pivots.append(login)
                        findings.append(
                            Finding(
                                category=FindingCategory.ACCOUNT,
                                label="GitHub Account (Email Search)",
                                value=html_url or f"https://github.com/{login}",
                                confidence=ConfidenceLevel.HIGH,
                                source=self.metadata.provider_id,
                                details={"username": login},
                            )
                        )
                        if avatar_url:
                            findings.append(
                                Finding(
                                    category=FindingCategory.AVATAR,
                                    label=f"GitHub Avatar ({login})",
                                    value=avatar_url,
                                    confidence=ConfidenceLevel.HIGH,
                                    source=self.metadata.provider_id,
                                )
                            )
            except json.JSONDecodeError:
                pass

        # 2. Search commits by author-email
        commits_resp = await context.http_client.request(
            "GET",
            self.COMMITS_URL,
            params={"q": f"author-email:{email}", "per_page": 5},
            headers=headers,
            use_cache=context.use_cache,
            cache_key=f"github_commits:{email}",
            contains_secrets=bool(token),
        )
        commit_repos: list[str] = []
        if commits_resp.status in {403, 429} and "rate limit" in commits_resp.text.lower():
            rate_limited = True
        elif commits_resp.ok:
            try:
                commit_data = json.loads(commits_resp.text)
                items: list[Any] = (
                    commit_data.get("items", []) if isinstance(commit_data, dict) else []
                )
                seen_names: set[str] = set()
                for item in items[:5]:
                    if not isinstance(item, dict):
                        continue
                    commit_info = item.get("commit", {}) or {}
                    author_info = commit_info.get("author", {}) or {}
                    author_name = sanitize_text(str(author_info.get("name") or ""), 120)
                    if author_name and author_name not in seen_names:
                        seen_names.add(author_name)
                        findings.append(
                            Finding(
                                category=FindingCategory.IDENTITY,
                                label="Git Commit Author Name",
                                value=author_name,
                                confidence=ConfidenceLevel.HIGH,
                                source=self.metadata.provider_id,
                            )
                        )

                    gh_author = item.get("author") or {}
                    if isinstance(gh_author, dict):
                        login = sanitize_text(str(gh_author.get("login") or ""), 80)
                        if login and login not in seen_logins:
                            seen_logins.add(login)
                            pivots.append(login)
                            findings.append(
                                Finding(
                                    category=FindingCategory.ACCOUNT,
                                    label="GitHub Account (Commit Author)",
                                    value=f"https://github.com/{login}",
                                    confidence=ConfidenceLevel.HIGH,
                                    source=self.metadata.provider_id,
                                    details={"username": login},
                                )
                            )

                    repo = item.get("repository") or {}
                    if isinstance(repo, dict):
                        full_name = str(repo.get("full_name") or "").strip()
                        if full_name and full_name not in commit_repos:
                            commit_repos.append(full_name)
                            findings.append(
                                Finding(
                                    category=FindingCategory.WEB_MENTION,
                                    label="GitHub Repository (Commit Match)",
                                    value=f"https://github.com/{full_name}",
                                    confidence=ConfidenceLevel.HIGH,
                                    source=self.metadata.provider_id,
                                    details={"repository": full_name},
                                )
                            )
            except json.JSONDecodeError:
                pass

        if not findings and rate_limited:
            return make_result(
                self.metadata,
                status=ProviderStatus.RATE_LIMITED,
                start_perf=start,
                error="GitHub unauthenticated rate limit reached; set optional GITHUB_TOKEN for 5,000 req/h",
            )

        return make_result(
            self.metadata,
            status=ProviderStatus.FOUND if findings else ProviderStatus.NOT_FOUND,
            start_perf=start,
            confidence=ConfidenceLevel.HIGH,
            findings=findings,
            pivot_candidates=pivots,
            raw_data={"logins": sorted(seen_logins), "repositories": commit_repos},
        )


__all__ = ["GitHubOsintProvider"]
