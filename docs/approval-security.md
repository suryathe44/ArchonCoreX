# Approval System Security (`core/approvals.py`)

## State Lifecycle
- `PENDING -> APPROVED -> CONSUMED`
- `PENDING -> DENIED`
- `PENDING -> EXPIRED`
- `APPROVED -> EXPIRED`

## Security Guarantees

1. **Cryptographic Payload Binding**: Every approval request stores `payload_hash = SHA-256(canonical_json({tenant_id, session_id, agent_id, tool_name, arguments}))`. Modifying any argument, session, tool, or using a different agent key fails verification.
2. **Expiration Enforcement**: Requests receive `expires_at = created_at + approval_ttl_seconds` (default `300s`). Both `decide()` and `verify_and_consume()` check expiration and transition expired tokens to `EXPIRED`.
3. **Administrator-Only Decisions**: `ApprovalManager.decide()` requires `admin_role == "admin"` (enforced both at FastAPI route level and inside `ApprovalManager`). Agents cannot self-approve. The authenticated `admin_key_id` and `actor` are recorded on the approval record.
4. **Atomic Single-Use Consumption**: `verify_and_consume()` executes inside a serialized SQLite `BEGIN IMMEDIATE` transaction with a conditional update:
   ```sql
   UPDATE approvals
   SET status = 'CONSUMED', consumed_at = ?, consumed_by_agent = ?
   WHERE tenant_id = ? AND approval_id = ? AND status = 'APPROVED'
   ```
   Under concurrent execution, `cursor.rowcount == 1` guarantees only one request can consume an approval token.
5. **Taint Precedence**: `PolicyEngine.evaluate()` evaluates taint restrictions before approval consumption—an approval token never bypasses an active `TAINTED` session block.
