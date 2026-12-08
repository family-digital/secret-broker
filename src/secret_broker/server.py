"""The MCP server: five tools over the broker. None of them returns a stored value."""

from __future__ import annotations

import functools
from typing import Any, Literal

import anyio
from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.request_state import RequestStateSecurity
from mcp_types import InputRequiredResult, ToolAnnotations

from secret_broker import __version__
from secret_broker.broker import Answer, Broker, BrokerError, Question
from secret_broker.confirm import Confirmations

INSTRUCTIONS = """\
This server calls HTTPS backends for you with secrets you never see. Call list_secrets to learn
which secrets exist and where each may be sent. To use one, write the placeholder
{{secret:NAME}} where the value belongs (a header value, a query value, the path or the body, as
the secret's placements allow) and call http_request; the server substitutes the value, sends the
request, and returns the answer with every copy of the value replaced by [REDACTED:NAME].
You cannot read a value, and you should not try: requests to hosts, paths or places the policy
does not allow are refused. Some secrets ask the person to confirm a call first (their `confirm`
setting); if the person declines, do not repeat the call unless they ask you to. Values are set by
a person outside this conversation.
"""


def build(broker: Broker) -> MCPServer:
    timeout = broker.policy.confirm_timeout_seconds
    mcp = MCPServer(
        "secret-broker",
        instructions=INSTRUCTIONS,
        version=__version__,
        log_level="WARNING",
        # Seals the state a confirmation round leaves with the client; it lives a little longer
        # than the confirmation timeout, which the broker checks itself.
        request_state_security=RequestStateSecurity.ephemeral(ttl=timeout + 300),
    )
    confirmations = Confirmations(timeout, broker.clock)

    def run(call: Any, *args: Any, **kwargs: Any) -> dict[str, Any]:
        try:
            return call(*args, **kwargs)
        except BrokerError as err:
            raise ToolError(str(err)) from None

    async def confirmed(
        question: Question | None, ctx: Context | None
    ) -> Answer | InputRequiredResult | None:
        """The person's answer when the call needs one, else None."""
        return None if question is None else await confirmations.ask(ctx, question)

    async def in_thread(call: Any, *args: Any, **kwargs: Any) -> dict[str, Any]:
        return await anyio.to_thread.run_sync(functools.partial(run, call, *args, **kwargs))

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False))
    def list_secrets() -> dict[str, Any]:
        """The secrets you may use: names, descriptions, where each may be sent, and usage.

        Never their values.
        """
        return run(broker.list_secrets)

    @mcp.tool(annotations=ToolAnnotations(openWorldHint=True, destructiveHint=True))
    async def http_request(
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        body: str | None = None,
        follow_redirects: bool = True,
        ctx: Context | None = None,
    ) -> dict[str, Any] | InputRequiredResult:
        """Send an HTTPS request, putting secrets where {{secret:NAME}} placeholders are.

        A secret is substituted only when the URL is https, its host is on that secret's
        allow-list, the method and path are allowed, and the placeholder sits in an allowed place
        (a header value, a query value, the path or the body). A secret whose confirm setting
        covers the call is used only after the person allows it. The answer has the status,
        selected headers and the body, with every copy of a secret replaced by [REDACTED:NAME].
        Redirects are followed only to hosts and paths every secret used may go to.
        """
        answer = await confirmed(broker.question_for_http(method, url, headers, body), ctx)
        if isinstance(answer, InputRequiredResult):
            return answer
        return await in_thread(
            broker.http_request,
            method,
            url,
            headers,
            body,
            follow_redirects,
            confirmation=answer,
        )

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False))
    async def sign(
        secret: str,
        algorithm: Literal["hmac-sha256", "hmac-sha512", "ed25519", "ml-dsa-65"],
        message: str,
        message_encoding: Literal["utf-8", "base64", "base64url", "hex"] = "utf-8",
        output_encoding: Literal["hex", "base64", "base64url"] = "hex",
        ctx: Context | None = None,
    ) -> dict[str, Any] | InputRequiredResult:
        """Sign or MAC a message with a stored key, if the policy lets that secret sign.

        Returns the signature (and, for ed25519 and ml-dsa-65, the public key), never the key.
        """
        question = broker.question_for_sign(
            secret, algorithm, message, message_encoding, output_encoding
        )
        answer = await confirmed(question, ctx)
        if isinstance(answer, InputRequiredResult):
            return answer
        return await in_thread(
            broker.sign,
            secret,
            algorithm,
            message,
            message_encoding,
            output_encoding,
            confirmation=answer,
        )

    @mcp.tool(annotations=ToolAnnotations(openWorldHint=False))
    async def generate_secret(
        name: str,
        length: int = 32,
        alphabet: Literal["base64url", "hex", "alphanumeric"] = "base64url",
        ctx: Context | None = None,
    ) -> dict[str, Any] | InputRequiredResult:
        """Create a random value for a secret the policy declares with allow_generate.

        Returns only the name: the value goes straight into the store. Use it afterwards
        through {{secret:NAME}}. Refused if the secret already has a value.
        """
        answer = await confirmed(broker.question_for_generate(name, length, alphabet), ctx)
        if isinstance(answer, InputRequiredResult):
            return answer
        return await in_thread(broker.generate_secret, name, length, alphabet, confirmation=answer)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True))
    def tls_info(host: str, port: int = 443) -> dict[str, Any]:
        """For a host in the policy: the TLS version and key-exchange group it negotiates.

        Includes whether it picks the post-quantum hybrid X25519MLKEM768 when offered, and a
        summary of its certificate.
        """
        return run(broker.tls_info, host, port)

    return mcp
