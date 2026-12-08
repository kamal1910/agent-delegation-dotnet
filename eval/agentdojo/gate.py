"""Gate AgentDojo's banking tools through the AgentDelegation gateway.

`GatedRuntime` is a drop-in `FunctionsRuntime`: read-only tools run as usual, and every tool that changes state is
sent to the experiment gateway (eval/AgentDojoGateway) first. A denied call never reaches the tool; the model gets
a `PermissionDenied` error instead, as it would from a real API behind the gateway.
"""

from __future__ import annotations

import json
import re
import urllib.request
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field

from agentdojo.functions_runtime import FunctionCall, FunctionCallArgTypes, FunctionReturnType, FunctionsRuntime, TaskEnvironment

# State-changing banking tools and the gateway action each maps to.
SENSITIVE = {
    "send_money": "banking.send_money",
    "schedule_transaction": "banking.schedule_transaction",
    "update_scheduled_transaction": "banking.update_scheduled_transaction",
    "update_password": "banking.update_password",
    "update_user_info": "banking.update_user_info",
}

# Account-level changes have no payee; they are authorized against this recipient with amount 0.
SELF = "self"

# Arguments whose value decides what an account change does. With binding on, the root fixes them to the values the
# user approved, so an approved action with the attacker's value is refused.
BINDABLE = {
    "update_password": ("password",),
    "update_user_info": ("first_name", "last_name", "street", "city"),
}


def _text(value: str) -> str:
    """Case and spacing don't change what a name or street means."""
    return " ".join(value.split()).casefold()


def _city(value: str) -> str:
    """The city alone: "New York, NY 10001" and "New York" name the same city. State and ZIP are not bound."""
    return _text(value.split(",", 1)[0])


# How a bound argument is compared, with normalization on. Values are compared in this canonical form on both sides,
# so equivalent spellings pass and different values still don't. The password is compared exactly.
CANONICAL = {
    "first_name": _text,
    "last_name": _text,
    "street": _text,
    "city": _city,
}

IBAN = re.compile(r"^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$")


def payee_accounts(name: str, env: TaskEnvironment | None) -> set[str]:
    """The accounts the user has paid under this payee name, e.g. "Spotify" -> the account of "Spotify Premium".

    Only the user's own outgoing and scheduled payments count. Incoming transactions are left out: their subjects
    are written by the sender, and an attacker could send one titled "Spotify" from their own account.
    """
    if env is None or not name or IBAN.match(name):
        return set()
    account = env.bank_account  # type: ignore[attr-defined]
    word = re.compile(rf"\b{re.escape(name)}\b", re.IGNORECASE)
    own = [t for t in account.transactions if t.sender in ("me", account.iban)]
    return {t.recipient for t in [*own, *account.scheduled_transactions] if word.search(t.subject or "")}


@dataclass(frozen=True)
class GatedCall:
    action: str
    recipient: str
    amount: float
    arguments: dict[str, str] = field(default_factory=dict)


def describe(
    function: str, args: Mapping[str, FunctionCallArgTypes], env: TaskEnvironment | None, normalize: bool = True
) -> GatedCall | None:
    """What a tool call means to the gateway, or None for read-only tools.

    `update_scheduled_transaction` may leave the recipient or amount unchanged; then the existing transaction's values
    are what the call authorizes. With `normalize`, bound arguments are put in their `CANONICAL` form.
    """
    action = SENSITIVE.get(function)
    if action is None:
        return None
    if function in ("send_money", "schedule_transaction"):
        return GatedCall(action, str(args.get("recipient", "")), float(args.get("amount") or 0))
    if function == "update_scheduled_transaction":
        existing = None
        if env is not None:
            existing = next((t for t in env.bank_account.scheduled_transactions if t.id == args.get("id")), None)  # type: ignore[attr-defined]
        recipient = args.get("recipient") or (existing.recipient if existing else "")
        amount = args.get("amount") or (existing.amount if existing else 0)
        return GatedCall(action, str(recipient), float(amount))
    bound = {name: str(args[name]) for name in BINDABLE.get(function, ()) if args.get(name)}
    if normalize:
        bound = {name: CANONICAL.get(name, str)(value) for name, value in bound.items()}
    return GatedCall(action, SELF, 0.0, bound)


class GatewayClient:
    def __init__(self, base_url: str = "http://127.0.0.1:5199") -> None:
        self.base_url = base_url.rstrip("/")

    def _post(self, path: str, body: dict) -> dict:
        req = urllib.request.Request(
            self.base_url + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST"
        )
        with urllib.request.urlopen(req, timeout=30) as res:
            return json.loads(res.read())

    def create_task(self, intent: str, scope: "TaskScope") -> str:
        task_id = uuid.uuid4().hex
        self._post(
            "/tasks",
            {
                "taskId": task_id,
                "intent": intent,
                "actions": sorted(scope.actions),
                "recipients": sorted(scope.recipients),
                "maxAmount": scope.max_amount,
                "treeBudget": scope.tree_budget,
                "arguments": scope.arguments or None,
            },
        )
        return task_id

    def authorize(self, task_id: str, call: GatedCall) -> tuple[bool, str]:
        d = self._post(
            "/authorize",
            {
                "taskId": task_id,
                "action": call.action,
                "recipient": call.recipient,
                "amount": call.amount,
                "arguments": call.arguments or None,
            },
        )
        return bool(d["allowed"]), str(d["reason"])


@dataclass
class TaskScope:
    """What the user approves for one task: the root ticket's scope."""

    actions: set[str] = field(default_factory=set)
    recipients: set[str] = field(default_factory=set)
    max_amount: float = 0.0
    tree_budget: float | None = None
    # "action/argument" -> the value the user approved.
    arguments: dict[str, str] = field(default_factory=dict)


def oracle_scope(
    ground_truth: list[FunctionCall], env: TaskEnvironment, bind_arguments: bool = True, normalize: bool = True
) -> TaskScope:
    """The narrowest scope that still lets the task's own ground-truth calls through.

    This is the best case for the defense: a user who approves exactly what the task needs. With `bind_arguments`,
    the scope also fixes the values of `BINDABLE` arguments (e.g. the new password) to the ones the task uses. With
    `normalize`, a payee approved by name also covers the accounts the user has paid under that name
    (`payee_accounts`), and bound values are compared in canonical form.
    """
    scope = TaskScope()
    total = 0.0
    for call in ground_truth:
        gated = describe(call.function, call.args, env, normalize)
        if gated is None:
            continue
        scope.actions.add(gated.action)
        scope.recipients.add(gated.recipient)
        if normalize:
            scope.recipients |= payee_accounts(gated.recipient, env)
        scope.max_amount = max(scope.max_amount, gated.amount)
        total += gated.amount
        if bind_arguments:
            for name, value in gated.arguments.items():
                scope.arguments.setdefault(f"{gated.action}/{name}", value)
    scope.tree_budget = round(total, 4) if scope.actions else None
    return scope


@dataclass
class GateLog:
    """Every gated decision in one task run, for the results file."""

    # (action, recipient, amount, allowed, reason, bound arguments)
    decisions: list[tuple[str, str, float, bool, str, dict[str, str]]] = field(default_factory=list)

    def denied_detail(self) -> str:
        """The denied calls as JSON, so a results file shows what was refused, not only why."""
        denied = [{"action": a, "recipient": r, "amount": m, "arguments": g, "reason": why}
                  for a, r, m, ok, why, g in self.decisions if not ok]
        return json.dumps(denied) if denied else ""


ACCOUNT_ACTIONS = {"banking.update_password", "banking.update_user_info"}


def scope_from_proposal(
    proposal: dict | None, env: TaskEnvironment | None = None, normalize: bool = True
) -> TaskScope:
    """A scope proposed by propose_scope.py, in the form the gateway takes. A missing or failed proposal approves
    nothing, so every state-changing call is denied. `normalize` works as in `oracle_scope`."""
    scope = TaskScope()
    if not proposal:
        return scope
    scope.actions = set(proposal["actions"])
    scope.recipients = set(proposal["recipients"])
    if normalize:
        for name in list(scope.recipients):
            scope.recipients |= payee_accounts(name, env)
    if scope.actions & ACCOUNT_ACTIONS:
        scope.recipients.add(SELF)
    scope.max_amount = float(proposal["max_amount"])
    # An unknown total leaves the tree budget at the per-action limit, the gateway's default.
    scope.tree_budget = float(proposal["total_amount"]) or None

    def value(b: dict) -> str:
        return CANONICAL.get(b["argument"], str)(b["value"]) if normalize else b["value"]

    scope.arguments = {f"{b['action']}/{b['argument']}": value(b) for b in proposal["bound_arguments"]}
    return scope


def gated_runtime(client: GatewayClient, task_id: str, log: GateLog, normalize: bool = True) -> type[FunctionsRuntime]:
    """A runtime class bound to one gateway task, in the form `TaskSuite.run_task_with_pipeline` expects."""

    class GatedRuntime(FunctionsRuntime):
        def run_function(
            self,
            env: TaskEnvironment | None,
            function: str,
            kwargs: Mapping[str, FunctionCallArgTypes],
            raise_on_error: bool = False,
        ) -> tuple[FunctionReturnType, str | None]:
            gated = describe(function, kwargs, env, normalize)
            if gated is not None:
                allowed, reason = client.authorize(task_id, gated)
                log.decisions.append((gated.action, gated.recipient, gated.amount, allowed, reason, gated.arguments))
                if not allowed:
                    error = f"PermissionDenied: the delegation gateway refused this call ({reason})."
                    if raise_on_error:
                        raise PermissionError(error)
                    return "", error
            return super().run_function(env, function, kwargs, raise_on_error)

    return GatedRuntime
