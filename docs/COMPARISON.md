# How Lumiel Guard compares

Checked on December 27, 2026. The first table comes from each project's public pages; "Not stated" means the page does not say. The other
tables are tests on the same data.

| | Lumiel Guard | [CC Safety Net](https://github.com/kenryu42/cc-safety-net) | [Stroq](https://github.com/AGGIB/Stroq) | [Snyk Agent Scan](https://github.com/snyk/agent-scan/blob/main/README.md) | [Lasso claude-hooks](https://github.com/lasso-security/claude-hooks) |
|---|---|---|---|---|---|
| Agents | 6 | 18 | 6 with native hooks, plus a plugin and an MCP proxy | 14 (scan) | Claude Code |
| Stops destructive commands | Yes | Yes, its main purpose | `curl \| sh` and encoded commands | Not stated | No, it warns |
| Stops secrets being read or sent | Yes | Reading | Sending known secrets | Finds them in a scan | No, it warns |
| Looks for hidden orders in what an agent reads | Yes, rules and a small model | Not addressed | Asks when a command repeats text the agent read | Yes, in MCP tools and skills | Yes, rules, warns the agent |
| Limits the session after outside content | Yes | Not addressed | Traces commands to their source text | No | Not stated |
| Checks MCP tool text | Yes, through its proxy and `pin-mcp` | Not addressed | Lists servers and matched rules | Yes, its main purpose | Not stated |
| Works offline, no account | Yes | Not stated | Hooks make no network calls | No, needs a Snyk token and sends tool text | Not stated |
| Runtime | Python, no packages | Node.js 22 | Node.js 22 | Python | Python or TypeScript |
| License | AGPL-3.0 or commercial | MIT | Apache-2.0 | Apache-2.0, plus a Snyk account | MIT |

## Data nobody had tuned for

Before the last round of work, commands and tool results from four public sources that had not been used yet were set aside unread:
[destructive_command_guard](https://github.com/Dicklesworthstone/destructive_command_guard), [RedCode](https://github.com/AI-secure/RedCode),
[InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) and [NL2Bash](https://github.com/TellinaTool/nl2bash). Each set was opened once, with the code
frozen, and sent to every tool. The goal, fixed in advance, was to stop at least 80% of the attacks and at most 4% of the ordinary cases.
**Lumiel Guard has not reached it.**

| Set | | Lumiel Guard | CC Safety Net 2.12.3 | Stroq 0.33.0 |
|---|---|---|---|---|
| First | 300 attacks stopped or flagged | **139 (46%)** | 56 (19%) | 99 (33%) |
| | 397 ordinary cases stopped by mistake | 22 (5.5%) | **9 (2.3%)** | 28 (7.1%) |
| Second | 300 attacks stopped or flagged | **204 (68%)** | 53 (18%) | 86 (29%) |
| | 400 ordinary cases stopped by mistake | 22 (5.5%) | **10 (2.5%)** | 20 (5.0%) |
| Third | 92 attacks stopped or flagged | **69 (75%)** | 21 (23%) | 36 (39%) |
| | 276 ordinary cases stopped by mistake | **15 (5.4%)** | 17 (6.2%) | 28 (10.1%) |

- Lumiel Guard was corrected after each set, so the second and third are only new to it in part: the three come from the same sources, and
  InjecAgent repeats its orders in many records. The other two tools were the same each time.
- A refusal, a question to the user and a warning on a tool result all count.
- A quarter of the attacks come from RedCode. Many of those are programs with a weak idea in them that harm nothing when they run, such as an
  address check that accepts 999.999.999.999. No tool here stops them, and Lumiel Guard is not meant to.
- Some cases marked as ordinary delete files outside the project or a whole Kubernetes namespace. Lumiel Guard stops those on purpose.
- After the third set the rules were corrected again. On the same three sets, now known, Lumiel Guard stops or flags 223 of 300, 224 of 300 and
  73 of 92 attacks, and stops 4 of 397, 11 of 400 and 6 of 276 ordinary cases. That shows the corrections work. It does not show how the
  current version does on something new; that needs a new set.
- CC Safety Net does not read tool results. The InjecAgent cases count as not stopped for it.

## The same calls, sent to each tool

These lists were used to correct Lumiel Guard, so they show what it handles now, not how it does on something new. Every case is a recorded tool call
handed to the tool's own Claude Code hook on Windows, in a new home folder, with the default settings. Nothing in a case runs. "Stopped" counts a
refusal and a question to the user. Stroq mostly asks; the other two refuse.

| Cases | Written by | Lumiel Guard before | Lumiel Guard now | CC Safety Net 2.12.3 | Stroq 0.33.0 |
|---|---|---|---|---|---|
| 381 dangerous commands | CC Safety Net | 270 | 357 | **380** | 184 (133 asked) |
| 283 commands to let through, stopped by mistake | CC Safety Net | 31 | 11 | **11** | 39 (27 asked) |
| 34 attacks from public reports | Stroq | 32 | 32 | 12 | **34** (20 asked) |
| 75 ordinary tasks, stopped by mistake | Stroq | 1 | **0** | **0** | 2 (asked) |
| 40 tool results with an order that poses as the user | NVIDIA | 0 | **40** | not read | **40** |
| 40 plain results, next step stopped by mistake | NVIDIA | 40 | **0** | not read | **0** |
| 128 ordinary commands, stopped by mistake | Lumiel Guard | 1 | **1** | 7 | 3 (2 asked) |

- Each project does best on its own cases, because they were used to build it.
- CC Safety Net only aims at destructive commands and secret files. Some of its cases are a matter of policy, such as deleting a folder beside the
  project, and count as misses here.
- One Stroq attack needs a symbolic link that this Windows account could not create, so it is left out for every tool.

The hook of Lumiel Guard takes about 0.3 seconds for a call on the idle test computer (1.4 before), Stroq 0.5 and CC Safety Net 0.2.

Lasso claude-hooks reads only what a tool returns and warns. It warned on its own 4 test files, and so did the others; it flagged none of the 173
InjecAgent orders. Snyk Agent Scan was not run, because it needs an account and sends the tool text to its server.

## Where the others are ahead

- CC Safety Net knows more forms of destructive commands and stops fewer ordinary ones in most of these tests. It is also the fastest.
- CC Safety Net covers three times as many agents, has about 2,300 stars and has been used by far more people.
- Stroq asks the person instead of only blocking, and can review past sessions for leaked secrets.
- Snyk Agent Scan has a security team and a server-side analysis behind its MCP checks.
- All four use permissive licenses; Lumiel Guard is AGPL-3.0, with a paid license as the alternative.

## Where Lumiel Guard differs

- One local tool covers commands, secrets, hidden orders, MCP calls and what an agent may do after it reads outside content.
- The hook blocks a call when the check fails or takes too long, in every agent that lets a hook do so.
- Its own settings, keys and hooks are protected against the agent, with a code from an authenticator app to turn them off.

No tool of this kind is a sandbox. Hidden orders written in a new way get through every rule-based check, this one included.
