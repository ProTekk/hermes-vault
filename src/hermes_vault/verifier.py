from __future__ import annotations

import os
import json
import socket
from dataclasses import dataclass
from urllib.parse import urlparse
import urllib.error
import urllib.request

from hermes_vault.models import VerificationCategory, VerificationResult


@dataclass(frozen=True)
class ProviderVerifierConfig:
    service: str
    url: str
    headers: dict[str, str]


class Verifier:
    def __init__(self, timeout_seconds: int = 10) -> None:
        self.timeout_seconds = timeout_seconds

    def verify(self, service: str, secret: str) -> VerificationResult:
        adapter = getattr(self, f"_verify_{service}", None)
        if adapter is None:
            return VerificationResult(
                service=service,
                category=VerificationCategory.unknown,
                success=False,
                reason="No provider-specific verifier is configured for this service.",
            )
        # For SSH credentials, the secret is encrypted CredentialSecret JSON
        # that contains both key data and metadata (host, user, port, etc.)
        if service == "ssh":
            return adapter(secret)
        return adapter(secret)

    def _verify_openai(self, secret: str) -> VerificationResult:
        return self._http_verify(ProviderVerifierConfig(
            service="openai",
            url="https://api.openai.com/v1/models",
            headers={"Authorization": f"Bearer {secret}"},
        ))

    def _verify_anthropic(self, secret: str) -> VerificationResult:
        return self._http_verify(ProviderVerifierConfig(
            service="anthropic",
            url="https://api.anthropic.com/v1/models",
            headers={
                "x-api-key": secret,
                "anthropic-version": "2023-06-01",
            },
        ))

    def _verify_minimax(self, secret: str) -> VerificationResult:
        url = os.environ.get("HERMES_VAULT_MINIMAX_VERIFY_URL")
        if not url:
            return VerificationResult(
                service="minimax",
                category=VerificationCategory.unknown,
                success=False,
                reason="MiniMax verification endpoint is not configured. Set HERMES_VAULT_MINIMAX_VERIFY_URL to a provider health or lightweight authenticated endpoint.",
            )
        return self._http_verify(ProviderVerifierConfig(
            service="minimax",
            url=url,
            headers={"Authorization": f"Bearer {secret}"},
        ))

    def _verify_github(self, secret: str) -> VerificationResult:
        return self._http_verify(ProviderVerifierConfig(
            service="github",
            url="https://api.github.com/user",
            headers={
                "Authorization": f"Bearer {secret}",
                "Accept": "application/vnd.github+json",
            },
        ))

    def _verify_supabase(self, secret: str) -> VerificationResult:
        # Supabase personal access tokens can be verified against the management API
        return self._http_verify(ProviderVerifierConfig(
            service="supabase",
            url="https://api.supabase.com/v1/projects",
            headers={
                "Authorization": f"Bearer {secret}",
                "Accept": "application/json",
            },
        ))

    def _verify_ssh(self, secret: str) -> VerificationResult:
        """Verify SSH credential connectivity using paramiko."""
        try:
            import paramiko
        except ImportError:
            return VerificationResult(
                service="ssh",
                category=VerificationCategory.unknown,
                success=False,
                reason="paramiko is not installed. Install with: pip install paramiko",
            )

        # Parse the secret as a credential record to extract metadata
        record = self._parse_ssh_credential(secret)
        if record is None:
            return VerificationResult(
                service="ssh",
                category=VerificationCategory.invalid_or_expired,
                success=False,
                reason="Secret is not a valid SSH credential record.",
            )

        host = record.get("host", "localhost")
        port = record.get("port", 22)
        user = record.get("user", None)
        key_data = record.get("key_data", None)
        password = record.get("password", None)
        key_type = record.get("key_type", None)

        if not user:
            return VerificationResult(
                service="ssh",
                category=VerificationCategory.endpoint_misconfiguration,
                success=False,
                reason="SSH credential missing required 'user' metadata.",
            )

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.MissingHostKeyPolicy())

        try:
            connect_kwargs = {
                "hostname": host,
                "port": port,
                "username": user,
                "timeout": min(self.timeout_seconds, 10),
            }

            if key_data and key_type:
                # Load key from in-memory data
                key = self._load_key_from_data(key_data, key_type)
                if key is None:
                    return VerificationResult(
                        service="ssh",
                        category=VerificationCategory.invalid_or_expired,
                        success=False,
                        reason="Failed to parse SSH private key from stored data.",
                    )
                connect_kwargs["pkey"] = key
            elif password:
                connect_kwargs["password"] = password
            else:
                return VerificationResult(
                    service="ssh",
                    category=VerificationCategory.invalid_or_expired,
                    success=False,
                    reason="SSH credential has no key data or password.",
                )

            client.connect(**connect_kwargs)

            # Execute a lightweight command to confirm the session works
            stdin, stdout, stderr = client.exec_command("echo ok", timeout=min(self.timeout_seconds, 5))
            stdout.channel.recv_exit_status()  # Wait for command to complete
            output = stdout.read().decode("utf-8", errors="ignore").strip()

            client.close()

            if output == "ok":
                return VerificationResult(
                    service="ssh",
                    category=VerificationCategory.valid,
                    success=True,
                    reason=f"SSH connection verified to {user}@{host}:{port}.",
                )
            else:
                return VerificationResult(
                    service="ssh",
                    category=VerificationCategory.unknown,
                    success=False,
                    reason=f"SSH connection established but command returned unexpected output: {output}",
                )

        except paramiko.AuthenticationException:
            client.close()
            return VerificationResult(
                service="ssh",
                category=VerificationCategory.invalid_or_expired,
                success=False,
                reason="SSH authentication failed. Credential may be invalid or expired.",
            )
        except paramiko.SSHException as exc:
            client.close()
            if "no hostkey" in str(exc).lower() or "host key verification" in str(exc).lower():
                return VerificationResult(
                    service="ssh",
                    category=VerificationCategory.unknown,
                    success=False,
                    reason=f"SSH host key error: {exc}",
                )
            return VerificationResult(
                service="ssh",
                category=VerificationCategory.invalid_or_expired,
                success=False,
                reason=f"SSH protocol error: {exc}",
            )
        except socket.timeout:
            client.close()
            return VerificationResult(
                service="ssh",
                category=VerificationCategory.network_failure,
                success=False,
                reason=f"SSH connection to {host}:{port} timed out.",
            )
        except (urllib.error.URLError, OSError) as exc:
            client.close()
            return self._classify_transport_error("ssh", exc)

    def _parse_ssh_credential(self, secret: str) -> dict | None:
        """Parse a stored SSH credential secret into its components."""
        try:
            payload = json.loads(secret)
            record = CredentialSecret.model_validate(payload)
            return record.metadata
        except Exception:
            return None

    def _load_key_from_data(self, key_data: str, key_type: str | None) -> paramiko.pkey.PKey | None:
        """Load a paramiko pkey from in-memory key data."""
        try:
            if key_type in ("ssh-rsa", None) or "RSA" in key_data:
                return paramiko.RSAKey.from_private_key_string(key_data)
            elif "ED25519" in key_data or key_type == "ssh-ed25519":
                return paramiko.Ed25519Key.from_private_key_string(key_data)
            elif "EC" in key_data or "ECDSA" in key_data or key_type == "ecdsa-sha2-nistp256":
                return paramiko.ECDSAKey.from_private_key_string(key_data)
            elif "DSA" in key_data or key_type == "ssh-dss":
                return paramiko.DSSKey.from_private_key_string(key_data)
            else:
                # Try each type in order
                for klass in (paramiko.RSAKey, paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.DSSKey):
                    try:
                        return klass.from_private_key_string(key_data)
                    except Exception:
                        continue
                return None
        except Exception:
            return None

    def _http_verify(self, config: ProviderVerifierConfig) -> VerificationResult:
        parsed = urlparse(config.url)
        if parsed.scheme not in {"https", "http"} or not parsed.netloc:
            return VerificationResult(
                service=config.service,
                category=VerificationCategory.endpoint_misconfiguration,
                success=False,
                reason=f"Verification endpoint is misconfigured: {config.url}",
            )
        request = urllib.request.Request(url=config.url, headers=config.headers, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                return VerificationResult(
                    service=config.service,
                    category=VerificationCategory.valid,
                    success=True,
                    reason="Credential verified successfully.",
                    status_code=response.getcode(),
                )
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="ignore")
            return self._classify_http_error(config.service, exc.code, body, dict(exc.headers.items()) if exc.headers else {})
        except (urllib.error.URLError, socket.timeout) as exc:
            return self._classify_transport_error(config.service, exc)
        except Exception as exc:
            return VerificationResult(
                service=config.service,
                category=VerificationCategory.unknown,
                success=False,
                reason=f"Unexpected verification error: {exc}",
            )

    def _classify_transport_error(
        self, service: str, exc: BaseException
    ) -> VerificationResult:
        return VerificationResult(
            service=service,
            category=VerificationCategory.network_failure,
            success=False,
            reason=f"Network failure during verification: {exc}",
        )

    def _classify_http_error(
        self, service: str, status_code: int, body: str, headers: dict[str, str] | None = None
    ) -> VerificationResult:
        lowered = body.lower()
        headers = {key.lower(): value for key, value in (headers or {}).items()}
        if status_code in (401, 400):
            return VerificationResult(
                service=service,
                category=VerificationCategory.invalid_or_expired,
                success=False,
                reason="Provider rejected the credential as invalid or expired.",
                status_code=status_code,
            )
        if status_code == 429 or headers.get("x-ratelimit-remaining") == "0":
            return VerificationResult(
                service=service,
                category=VerificationCategory.rate_limit,
                success=False,
                reason="Provider rate limit reached during verification.",
                status_code=status_code,
            )
        if status_code == 403:
            category = (
                VerificationCategory.rate_limit
                if "rate limit" in lowered or "ratelimit" in lowered or headers.get("x-ratelimit-remaining") == "0"
                else VerificationCategory.permission_scope_issue
            )
            reason = (
                "Provider reported a rate limit condition."
                if category is VerificationCategory.rate_limit
                else "Provider rejected the credential because of permissions or scope."
            )
            return VerificationResult(
                service=service,
                category=category,
                success=False,
                reason=reason,
                status_code=status_code,
            )
        if status_code == 404:
            return VerificationResult(
                service=service,
                category=VerificationCategory.endpoint_misconfiguration,
                success=False,
                reason="Verification endpoint appears misconfigured or unavailable.",
                status_code=status_code,
            )
        return VerificationResult(
            service=service,
            category=VerificationCategory.unknown,
            success=False,
            reason=f"Provider returned status {status_code}: {self._compact_body(body)}",
            status_code=status_code,
        )

    def _compact_body(self, body: str) -> str:
        try:
            parsed = json.loads(body)
            return json.dumps(parsed, sort_keys=True)[:200]
        except Exception:
            return body[:200]
