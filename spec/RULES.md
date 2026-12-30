# Rules

Behavior the app must keep, learned from `MinSudo.cpp` audit and user requirements. Add more with `rust-anything rules --add`.

- Default environment block MUST be created with `CreateEnvironmentBlock(&env, target_token, FALSE)` so caller user variables never leak unless `--InheritEnv` / `-IE` is explicitly specified.
- Working directory normalization MUST preserve drive roots (e.g. `C:\`) and UNC roots (e.g. `\\server\share\`), and MUST NOT panic or trigger UB on empty input.
- Stage 1 console attachment MUST check `GetConsoleWindow()` before attaching and check `AttachConsole(ATTACH_PARENT_PROCESS)`'s return value; it MUST NOT blindly call `FreeConsole()` and break redirected pipes.
- Exit code MUST propagate the child process exit code via `GetExitCodeProcess`; CLI errors exit `2`, runtime errors exit `1`.
- Option parsing MUST reject unknown options even when combined with valid flags or a command, and MUST reject conflicting token source flags.
- `--` MUST stop option parsing so child commands and flags pass verbatim.
- Manifest MUST remain `asInvoker` (no `requireAdministrator` forcing elevation for `--Help`, `--Version`, or Stage 0 CLI validation).
