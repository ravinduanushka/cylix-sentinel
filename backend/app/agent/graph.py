from langgraph.graph import StateGraph, END
from app.agent.state import SentinelState
from app.agent.nodes.security_nodes import (
    recon_node,
    auditor_node,
    exploit_writer_node,
    patch_engineer_node,
    verifier_node,
    reporter_node,
)
from app.config import settings


def route_after_audit(state: SentinelState) -> str:
    # Skip exploit/patch pipeline if no vulnerability was detected
    if not state["has_vulnerability"]:
        return "reporter"
    return "exploit_writer"


def route_after_verification(state: SentinelState) -> str:
    # Retry patching up to max_reflection_retries if sandbox test fails
    if state["verification_passed"]:
        return "reporter"
    if state["retry_count"] >= settings.max_reflection_retries:
        return "reporter"
    if state["tokens_used"] >= settings.max_tokens_per_pr:
        return "reporter"
    return "patch_engineer"


def build_sentinel_graph():
    # Assemble the 6-node DevSecOps LangGraph workflow with bounded Reflexion loop
    workflow = StateGraph(SentinelState)

    workflow.add_node("recon", recon_node)
    workflow.add_node("auditor", auditor_node)
    workflow.add_node("exploit_writer", exploit_writer_node)
    workflow.add_node("patch_engineer", patch_engineer_node)
    workflow.add_node("verifier", verifier_node)
    workflow.add_node("reporter", reporter_node)

    workflow.set_entry_point("recon")
    workflow.add_edge("recon", "auditor")
    workflow.add_conditional_edges(
        "auditor",
        route_after_audit,
        {
            "exploit_writer": "exploit_writer",
            "reporter": "reporter",
        },
    )
    workflow.add_edge("exploit_writer", "patch_engineer")
    workflow.add_edge("patch_engineer", "verifier")
    workflow.add_conditional_edges(
        "verifier",
        route_after_verification,
        {
            "patch_engineer": "patch_engineer",
            "reporter": "reporter",
        },
    )
    workflow.add_edge("reporter", END)

    return workflow.compile()


# Compiled agent instance
sentinel_agent = build_sentinel_graph()