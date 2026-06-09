"""Auth CLI commands — browserless session keepalive.

`nlm auth refresh` pokes ``accounts.google.com/RotateCookies`` to renew the
short-lived ``__Secure-1PSIDTS`` cookie and persist it, keeping a session alive
without re-running ``nlm login`` (which launches Chrome). Designed to be run on a
schedule (Windows Task Scheduler / cron) every ~15 minutes for idle profiles.
"""

import typer

from notebooklm_tools.cli.utils import make_console
from notebooklm_tools.services.auth import refresh_session_cookies

console = make_console()
app = typer.Typer(
    help="Manage authentication and session keepalive",
    rich_markup_mode="rich",
    no_args_is_help=True,
)


@app.command("refresh")
def refresh(
    profile: str | None = typer.Option(None, "--profile", "-p", help="Profile to refresh"),
) -> None:
    """Refresh the rotating Google session cookie (no browser).

    Renews ``__Secure-1PSIDTS`` via RotateCookies and saves it. Run this on a
    schedule (e.g. Task Scheduler every 15 min) so an idle profile never lapses.
    """
    result = refresh_session_cookies(profile=profile)

    if result["ok"] and result["rotated"]:
        console.print("[green]✓[/green] Session cookie rotated and saved.")
        return
    if result["ok"]:
        console.print("[green]✓[/green] Session is valid (no rotation needed this cycle).")
        return

    reason = result["reason"] or "unknown"
    if reason == "expired":
        console.print(
            "[red]✗[/red] Session is fully expired (RotateCookies returned 401). "
            "Run [bold]nlm login[/bold] to re-authenticate."
        )
    elif reason == "env_override":
        console.print(
            "[yellow]![/yellow] NOTEBOOKLM_COOKIES is set in the environment; rotation "
            "can't be persisted. Update that value or use [bold]nlm login[/bold] instead."
        )
    elif reason == "no_tokens":
        console.print("[red]✗[/red] No saved credentials found. Run [bold]nlm login[/bold] first.")
    elif reason == "permission_denied":
        console.print(
            "[red]✗[/red] The credential store is not accessible to this process. "
            "Run this command from the same (elevated) account that created the profile, "
            "or grant your user access to [bold]~/.notebooklm-mcp-cli/profiles[/bold]."
        )
    else:
        console.print(f"[red]✗[/red] Could not refresh session: {reason}")
    raise typer.Exit(1)
