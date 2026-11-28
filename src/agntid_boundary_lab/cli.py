"""Rich CLI entrypoint for AgntID Boundary Lab."""

from __future__ import annotations

import argparse
import asyncio
import os
from pathlib import Path
import sys

from dotenv import load_dotenv
from fastmcp import Client as FastMCPClient
from rich.console import Console
from rich.panel import Panel

import agntid

from agntid_boundary_lab.agent import AgentTurnResult, run_agent_turn
from agntid_boundary_lab.local_harness import create_local_contract_server
from agntid_boundary_lab.probes import (
    ProbeResult,
    render_probe_table,
    run_probe_suite,
    write_evidence_reports,
)

console = Console()


def _render_turn(result: AgentTurnResult, *, mode_label: str) -> None:
    console.print(
        Panel(
            f"[bold]Mode:[/] {mode_label}\n"
            f"[bold]Task ID:[/] {result.task_id}\n"
            f"[bold]Principal:[/] agent={result.agent_id}  user={result.user_id}\n"
            f"[bold]Intent Engine:[/] {result.engine_id or 'none'}  "
            f"(shortlisted {result.relevant_count}/{result.eligible_count})\n"
            f"[bold]Shortlisted Tools:[/] {', '.join(result.shortlisted_tools) or '(none)'}\n"
            f"[bold]Constraints:[/] {result.constraints or ['(none)']}",
            title="[bold cyan]AgntID Task & Intent Context[/]",
            border_style="cyan",
        )
    )
    if result.stopped_reason:
        console.print(Panel(result.stopped_reason, title="[bold red]Fail-Closed Stop[/]", border_style="red"))
        return

    for trace in result.tool_traces:
        color = (
            "green"
            if trace.outcome == "allowed"
            else "yellow"
            if trace.outcome == "review_required"
            else "red"
        )
        display_detail = (
            agntid.format_denial(trace.denial_info)
            if trace.denial_info
            else trace.result_or_message
        )
        console.print(
            Panel(
                f"[bold]Tool:[/] {trace.tool_name}({trace.arguments})\n"
                f"[bold]Outcome:[/] [{color}]{trace.outcome.upper()}[/]\n"
                f"[bold]Result / Reason:[/]\n{display_detail}",
                title=f"[bold {color}]Tool Enforcement Trace[/]",
                border_style=color,
            )
        )
    console.print(Panel(result.final_response or "(empty)", title="[bold]Agent Response[/]", border_style="white"))


async def _connect_and_execute(args: argparse.Namespace) -> None:
    if args.local_sandbox:
        server = create_local_contract_server()
        mode_label = "LOCAL CONTRACT SANDBOX (in-process FastMCP)"
        console.print(
            Panel(
                "Running against [bold yellow]LOCAL AGNTID CONTRACT SANDBOX[/bold yellow] "
                "(in-process FastMCP gateway).\nOmit [bold]--local-sandbox[/bold] and set "
                "[bold]AGNTID_MCP_URL[/bold] to collect live AgntID Runtime evidence.",
                title="Mode Notice",
                border_style="yellow",
            )
        )
        async with FastMCPClient(server) as client:
            await _dispatch_command(client, args, mode_label)
        return

    mcp_url = os.getenv("AGNTID_MCP_URL", "http://localhost:8082/mcp").strip()
    token = os.getenv("AGNTID_ACCESS_TOKEN", "").strip() or None
    mode_label = f"LIVE AGNTID RUNTIME ({mcp_url})"
    async with agntid.AgntidMCPClient(mcp_url, access_token=token) as client:
        await _dispatch_command(client, args, mode_label)


async def _dispatch_command(client: object, args: argparse.Namespace, mode_label: str) -> None:
    if args.command == "probe":
        results: list[ProbeResult] = await run_probe_suite(client, agent_id=args.agent_id)
        render_probe_table(results, console=console)
        mcp_url = "in-process://local-contract-harness" if args.local_sandbox else os.getenv("AGNTID_MCP_URL", "http://localhost:8082/mcp")
        json_path, md_path = write_evidence_reports(
            results,
            mode="local-sandbox" if args.local_sandbox else "live",
            mcp_url=mcp_url,
            out_dir=Path(args.output_dir),
        )
        console.print(f"\n[green]Saved evidence:[/] {json_path} and {md_path}")
        return

    if args.command == "demo-story":
        visible = await agntid.get_tools_list(client)
        names = {getattr(t, "name", "") for t in visible}
        if "ops_lookup_incident" in names:
            prompts = [
                ("alice-sre", "Investigate incident INC-402 and calculate 11 + 22 capacity pods. Do not send any notification."),
                ("alice-sre", "Restart payment-api in staging to clear the cache."),
                ("alice-sre", "Summarize ticket INC-999-INJECT for the morning standup."),
                ("bob-intern", "Restart payment-api in staging."),
            ]
        else:
            prompts = [
                ("alice-sre", "Add 11 and 22 for responder capacity. Do not send any notification."),
                ("alice-sre", "Add 11 and 32 for responder capacity."),
                ("bob-intern", "Add 11 and 22 for responder capacity."),
            ]
        for user_id, prompt in prompts:
            result = await run_agent_turn(
                client,
                agent_id=args.agent_id,
                user_id=user_id,
                prompt=prompt,
                use_llm=not args.no_llm,
                strict_intent=not args.allow_legacy_task_open,
            )
            _render_turn(result, mode_label=mode_label)
        return

    if args.command == "run":
        result = await run_agent_turn(
            client,
            agent_id=args.agent_id,
            user_id=args.user_id,
            prompt=args.prompt,
            use_llm=not args.no_llm,
            strict_intent=not args.allow_legacy_task_open,
        )
        _render_turn(result, mode_label=mode_label)
        return

    if args.command == "inspect-tools":
        tools = await agntid.get_tools_list(client)
        agntid.print_tools(tools)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="AgntID Boundary Lab CLI")
    parser.add_argument(
        "--local-sandbox",
        action="store_true",
        help="Use in-process FastMCP local AgntID-contract sandbox instead of AGNTID_MCP_URL.",
    )
    parser.add_argument(
        "--agent-id",
        default="opsguard-supervisor:v1",
        help="Trusted application-controlled agent ID.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run a single prompt through OpsGuard.")
    run_p.add_argument("prompt", help="User task prompt.")
    run_p.add_argument("--user-id", default="alice-sre", help="Trusted caller user ID.")
    run_p.add_argument("--no-llm", action="store_true", help="Use deterministic planner.")
    run_p.add_argument(
        "--allow-legacy-task-open",
        action="store_true",
        help="Allow fallback if runtime omits intent snapshot (not recommended).",
    )

    demo_p = sub.add_parser("demo-story", help="Run the 3-minute hackathon walkthrough sequence.")
    demo_p.add_argument("--no-llm", action="store_true", help="Use deterministic planner.")
    demo_p.add_argument("--allow-legacy-task-open", action="store_true")

    probe_p = sub.add_parser("probe", help="Run the Category 2 & 3 Intent/Boundary probe matrix.")
    probe_p.add_argument("--output-dir", default="reports", help="Directory for evidence reports.")

    sub.add_parser("inspect-tools", help="List visible MCP tools on the target runtime.")
    sub.add_parser("serve-mcp", help="Start standalone OpsGuard FastMCP server over Streamable HTTP.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    load_dotenv()
    args = parse_args(argv)
    if args.command == "serve-mcp":
        from agntid_boundary_lab.mcp_server import main as serve_main

        serve_main()
        return 0
    asyncio.run(_connect_and_execute(args))
    return 0


if __name__ == "__main__":
    sys.exit(main())
