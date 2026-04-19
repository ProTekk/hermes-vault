from __future__ import annotations

import fnmatch
import os
from pathlib import Path

from hermes_vault.config import AppSettings
from hermes_vault.detectors import detect_matches, fingerprint_secret
from hermes_vault.models import FindingRecord, FindingSeverity
from hermes_vault.policy import PolicyEngine
from hermes_vault.permissions import permission_finding

try:
    import pathspec
except ModuleNotFoundError:  # pragma: no cover - exercised via fallback tests
    pathspec = None


TEXT_SUFFIXES = {
    ".env",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".txt",
    ".md",
    ".sh",
    ".bashrc",
    ".zshrc",
    ".profile",
}
MAX_FILE_BYTES = 512_000
COMMENT_PREFIXES = ("#", "//", ";", "--")


class Scanner:
    def __init__(self, settings: AppSettings, policy: PolicyEngine | None = None) -> None:
        self.settings = settings
        self.policy = policy or PolicyEngine()

    def scan(self, paths: list[Path] | None = None) -> list[FindingRecord]:
        roots = [path.expanduser() for path in (paths or self.settings.default_scan_roots)]
        findings: list[FindingRecord] = []
        fingerprint_paths: dict[str, list[str]] = {}
        ignore_patterns = self._load_ignore_patterns()

        for root in roots:
            if not root.exists():
                continue
            if root.is_file():
                findings.extend(self._scan_file(root, fingerprint_paths))
                insecure = permission_finding(root)
                if insecure:
                    findings.append(insecure)
                continue

            for path in root.rglob("*"):
                if self._is_ignored(path, ignore_patterns):
                    continue
                if not path.is_file():
                    continue
                findings.extend(self._scan_file(path, fingerprint_paths))
                insecure = permission_finding(path)
                if insecure:
                    findings.append(insecure)

        findings.extend(self._duplicate_findings(fingerprint_paths))
        return findings

    def _scan_file(
        self, path: Path, fingerprint_paths: dict[str, list[str]]
    ) -> list[FindingRecord]:
        if not self._looks_like_text(path):
            return []
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        file_findings: list[FindingRecord] = []
        severity, recommendation_prefix = self._classify_plaintext_path(path)
        for line_number, line in enumerate(content.splitlines(), start=1):
            stripped = line.lstrip()
            if not stripped or stripped.startswith(COMMENT_PREFIXES):
                continue
            for detector, secret in detect_matches(line):
                fingerprint = fingerprint_secret(secret)
                fingerprint_paths.setdefault(fingerprint, []).append(str(path))
                file_findings.append(
                    FindingRecord(
                        severity=severity,
                        kind="plaintext_secret",
                        path=str(path),
                        service=detector.service,
                        fingerprint=fingerprint,
                        recommendation=recommendation_prefix + f" {detector.recommendation}",
                        line_number=line_number,
                        detail=f"Detected {detector.credential_type} candidate",
                    )
                )
        return file_findings

    def _duplicate_findings(self, fingerprint_paths: dict[str, list[str]]) -> list[FindingRecord]:
        duplicates: list[FindingRecord] = []
        for fingerprint, paths in fingerprint_paths.items():
            if len(paths) < 2:
                continue
            for path in paths:
                duplicates.append(
                    FindingRecord(
                        severity=FindingSeverity.high,
                        kind="duplicate_secret",
                        path=path,
                        fingerprint=fingerprint,
                        recommendation="Consolidate this credential into Hermes Vault so there is a single source of truth.",
                        detail=f"Duplicate fingerprint found in {len(paths)} files.",
                    )
                )
        return duplicates

    def _looks_like_text(self, path: Path) -> bool:
        if path.suffix.lower() in TEXT_SUFFIXES:
            return True
        return any(path.name.endswith(suffix) for suffix in TEXT_SUFFIXES)

    def _load_ignore_patterns(self) -> list[str]:
        if not self.settings.ignore_path.exists():
            return []
        return [
            line.strip()
            for line in self.settings.ignore_path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]

    def _is_ignored(self, path: Path, patterns: list[str]) -> bool:
        if not patterns:
            return False
        text = str(path)
        if pathspec is not None:
            spec = pathspec.PathSpec.from_lines("gitwildmatch", patterns)
            return spec.match_file(text)
        return any(fnmatch.fnmatch(text, pattern) for pattern in patterns)

    def _classify_plaintext_path(self, path: Path) -> tuple[FindingSeverity, str]:
        return self.policy.classify_plaintext_storage(path)

    def scan_ssh_config(self, config_path: Path) -> list[FindingRecord]:
        """Parse an SSH config file and detect IdentityFile/ProxyJump references."""
        findings: list[FindingRecord] = []
        if not config_path.exists():
            return findings

        content = config_path.read_text(encoding="utf-8", errors="ignore")
        lines = content.splitlines()

        current_host = None
        current_user = None
        current_identity_files = []
        current_proxy_jump = None

        for line_number, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            # Parse Host directive
            if stripped.lower().startswith("host "):
                # Flush previous block
                if current_host and current_identity_files:
                    for idf in current_identity_files:
                        findings.append(
                            FindingRecord(
                                severity=FindingSeverity.medium,
                                kind="ssh_identity_file",
                                path=str(config_path),
                                service="ssh",
                                recommendation=f"Import the key at '{idf}' into Hermes Vault for host '{current_host}'.",
                                line_number=line_number,
                                detail=f"IdentityFile for Host {current_host}",
                            )
                        )
                current_host = stripped[5:].strip()
                current_user = None
                current_identity_files = []
                current_proxy_jump = None
                continue

            # Parse User directive
            if stripped.lower().startswith("user "):
                current_user = stripped[5:].strip()
                continue

            # Parse IdentityFile directive
            if stripped.lower().startswith("identityfile "):
                idf = stripped[13:].strip().strip("\"'")
                current_identity_files.append(idf)
                continue

            # Parse ProxyJump directive
            if stripped.lower().startswith("proxyjump "):
                pj = stripped[10:].strip()
                current_proxy_jump = pj
                findings.append(
                    FindingRecord(
                        severity=FindingSeverity.medium,
                        kind="ssh_proxy_jump",
                        path=str(config_path),
                        service="ssh",
                        recommendation=f"Store jump host credentials for '{pj}' in Hermes Vault.",
                        line_number=line_number,
                        detail=f"ProxyJump for Host {current_host}",
                    )
                )

        # Flush last block
        if current_host and current_identity_files:
            for idf in current_identity_files:
                findings.append(
                    FindingRecord(
                        severity=FindingSeverity.medium,
                        kind="ssh_identity_file",
                        path=str(config_path),
                        service="ssh",
                        recommendation=f"Import the key at '{idf}' into Hermes Vault for host '{current_host}'.",
                        line_number=len(lines),
                        detail=f"IdentityFile for Host {current_host}",
                    )
                )

        return findings
