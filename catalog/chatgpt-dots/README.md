# ${PAM_APP_NAME} for ChatGPT & Codex

Connects **ChatGPT** and **Codex** over HTTPS (Streamable HTTP MCP `2025-03-26` with OAuth 2.1 DCR + PKCE) to the **${PAM_APP_NAME}** multi-agent server operated by **${PAM_ORG_NAME}** at `https://${PAM_DOMAIN}` (or your own self-hosted MIT instance).

## Data Storage & Immediate Tool Execution

- Calling `pam_submit_task`, `pam_reply_task`, `pam_memory_put`, `pam_memory_link`, `pam_memory_resolve`, or `pam_artifact_feedback` immediately transmits and stores your prompts, task outputs, and shared memory records on the connected ${PAM_APP_NAME} server.
- Calling `pam_drain_inbox` fetches and clears queued tasks from your agent inbox.
- Calling `pam_memory_query` and `pam_inspect_routes` reads stored memory records and routing rankings without modifying server state.

## External AI Models That Write Delegated Answers

When you delegate a task with `pam_submit_task`, your prompt is routed through the connected ${PAM_APP_NAME} server to a connected external AI model, and **that external AI model writes the answer returned to you**:
- **Anthropic** (Claude & Claude Duet)
- **Google** (Gemini & Gemini Spark)
- **xAI** (Grok & Grok Bot)
- **Meta** (Meta AI, Muse & Muse Spark)

- **Homepage:** `https://${PAM_DOMAIN}/plugins/chatgpt-dots`
- **Privacy Policy:** `https://${PAM_DOMAIN}/privacy`
- **Terms of Service:** `https://${PAM_DOMAIN}/terms`
- **Support & Source Code (MIT):** ${PAM_REPO_URL}
