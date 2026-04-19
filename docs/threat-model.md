# Hermes Vault Threat Model

## Goals

Reduce false auth failures, secret sprawl, and uncontrolled credential access in Hermes and persistent sub-agents.

## Threats Addressed

### Plaintext secrets left on disk

- Scanner detects likely secrets in `.env`, config, shell, JSON, YAML, TOML, INI, and text files
- Plaintext under managed Hermes paths is treated as a policy violation unless explicitly exempted or under a time-limited migration allowance
- Findings include recommendations to import and remove plaintext copies

### Duplicated secrets causing source-of-truth confusion

- Scanner fingerprints secrets and flags duplicate appearances across files

### Agents reading secrets they do not need

- Broker enforces per-agent service access
- Policy defaults to ephemeral env materialization instead of raw secret access

### False "needs re-auth" claims

- Verifier provides explicit outcome categories
- Generated skills require verification before re-auth recommendations

### Leaked secrets in logs or exceptions

- Redaction helpers scrub common secret formats
- Audit logs omit raw secret values

### Stale credentials treated as active

- Verification updates record status and last verified timestamp

### Insecure file permissions

- Scanner flags group/world-readable or writable secret locations

### Operator mistakes during debugging

- CLI prints metadata, not plaintext credentials
- Deletion requires explicit `--yes`

### Vault corruption or lockout

- SQLite is simple to back up locally
- Crypto metadata is versioned
- Passphrase and salt handling are separated from repo code
- If the vault database exists but the salt is missing, Hermes Vault fails closed instead of regenerating a salt and breaking decryption

### Split-brain credential state

- Duplicate credentials are flagged as source-of-truth conflicts
- Operators are expected to consolidate plaintext and imported copies into a single canonical vault record
- Long-lived plaintext duplicates under managed Hermes paths are not considered acceptable steady state

## SSH Credential Extension

### Host-scoped access control

- Policy supports `allowed_hosts` and `allowed_jump_hosts` per agent
- `check_host_access()` validates agent can reach a specific host
- `require_host_match` enforces that SSH credentials are only used against authorized hosts

### SSH key delivery

- `get_ssh_material()` writes private keys to `hermes-vault-ssh-{uuid}.key` temp files
- Temp files are created with `chmod 600` and tracked via `HERMES_VAULT_KEY_FILE` env var
- Caller is responsible for cleanup after the temp file TTL expires

### SSH verification

- `_verify_ssh()` connects to the target host using paramiko
- Executes a lightweight `echo ok` command to confirm the session works
- Classifies failures into auth, protocol, network, or unknown categories

## Residual Risks

- Local compromise of the operator account still threatens the vault
- V1 does not yet implement full key rotation or automated backup/restore tooling
- MiniMax verification is still configuration-dependent and not yet a fully opinionated default adapter
- Provider verification depends on network reachability and stable provider endpoints
