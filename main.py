import os
from dotenv import load_dotenv
from agent_framework import Agent
from agent_framework.openai import OpenAIChatClient
from agent_framework_foundry_hosting import ResponsesHostServer

from agent.prompts import SYSTEM_INSTRUCTIONS
from agent.tools import (
    get_change,
    get_ci_context,
    propose_cab_decision,
    score_change_tool,
    search_precedents,
)

load_dotenv()

key = os.getenv("OPENAI_API_KEY")
if not key:
    raise RuntimeError("Set OPENAI_API_KEY in your environment or .env")

client = OpenAIChatClient(
    model=os.getenv("OPENAI_MODEL", "gpt-4.1-mini"),
    api_key=key,
)

agent = Agent(
    client=client,
    name="Change Risk Assessor",
    description="Evaluates network and cloud RFCs using CMDB context, hybrid precedent retrieval, and deterministic risk scoring.",
    instructions=SYSTEM_INSTRUCTIONS,
    tools=[
        get_change,
        get_ci_context,
        search_precedents,
        score_change_tool,
        propose_cab_decision,
    ],
)

server = ResponsesHostServer(agent)

if __name__ == "__main__":
    server.run()
