# Agent hook event fixtures (docs/M30-agents.md §7.1, docs/M31-copilot.md §7.1)

One file per event Snare registers, read 2026-12-17.

**Cursor** — <https://cursor.com/docs/agent/hooks> (served from docs.grok.com/build/agents-window/hooks).
Event fields are the docs' example for that event, verbatim. The fields every event carries
("Common schema": `conversation_id`, `generation_id`, `hook_event_name`, `cursor_version`,
`workspace_roots`, `user_email`, `transcript_path`) are added with plain values, because the
per-event examples leave them out. Placeholders such as `<full terminal command>` are filled in.

- `cursor-preToolUse.json`
- `cursor-beforeShellExecution.json`
- `cursor-beforeMCPExecution.json` (`tool_input` is a JSON string, as documented)
- `cursor-postToolUse.json` (`tool_output` is a JSON string, as documented)

**Codex CLI** — <https://developers.openai.com/codex/hooks> (served from learn.chatgpt.com/docs/hooks)
and the generated schemas it links, `codex-rs/hooks/schema/generated/pre-tool-use.command.input.schema.json`
and `post-tool-use.command.input.schema.json` in github.com/openai/codex. Every field the
schema marks required is present; the docs give no full example, so the values are plain.

- `codex-PreToolUse.json` (a `Bash` call: `tool_input.command`)
- `codex-PreToolUse-apply_patch.json` (`tool_name` stays `apply_patch`; the patch is in `command`)
- `codex-PostToolUse.json`

**GitHub Copilot** — <https://docs.github.com/en/copilot/reference/hooks-reference>, the
"VS Code compatible" payloads that the PascalCase event names select. Field names and types are
the reference's (`hook_event_name`, `session_id`, an ISO 8601 `timestamp`, `cwd`, `tool_name`,
`tool_input`; `tool_result.result_type` and `text_result_for_llm` after a tool; `error` after a
failure). The reference gives types, not examples, so the values are plain. It doesn't list each
tool's arguments either: `file_text` for a create and the `tracker-create_issue` name of an MCP
tool are illustrative. Snare checks every string in `tool_input`, whatever the field is called.

- `copilot-PreToolUse.json` (`Bash`, Copilot's Claude-style name for `bash` and `powershell`)
- `copilot-PreToolUse-create.json` (`Write`, Copilot's `create`)
- `copilot-PreToolUse-mcp.json` (an MCP tool keeps its runtime name)
- `copilot-PostToolUse.json`
- `copilot-PostToolUseFailure.json`

Every value is fake. Tests put honey and guarded values into copies of these at run time.
