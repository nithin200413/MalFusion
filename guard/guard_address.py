"""Find the link that Guard just refused in the address bar of the browser.

A secure link reaches Guard as the name of the site only. After the refusal the browser shows an error page with the
whole link in its address bar. It is read only after a click on "View safely", through the same Windows interface that
screen readers use, and only a link to the refused site is used. Everything else that was read is dropped at once.
"""

from __future__ import annotations

import os
import re
import subprocess
import time

from guard_core import NO_WINDOW, SYSTEM32

# Goes through the windows of the known browsers, front window first, and prints the text of their input fields.
# The web page itself ("Document") is never entered.
_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$browsers = 'chrome', 'msedge', 'firefox', 'brave', 'opera', 'vivaldi'
$ids = @(Get-Process $browsers | ForEach-Object Id)
$type = [Windows.Automation.ControlType]
$walker = [Windows.Automation.TreeWalker]::ControlViewWalker
$window = $walker.GetFirstChild([Windows.Automation.AutomationElement]::RootElement)
while ($window) {
  if ($ids -contains $window.Current.ProcessId) {
    $queue = [Collections.Generic.Queue[object]]::new(); $queue.Enqueue($window); $seen = 0
    while ($queue.Count -and $seen -lt 400) {
      $item = $queue.Dequeue(); $seen++
      $kind = $item.Current.ControlType
      if ($kind -eq $type::Document) { continue }
      if ($kind -eq $type::Edit -or $kind -eq $type::ComboBox) {
        $pattern = $null
        if ($item.TryGetCurrentPattern([Windows.Automation.ValuePattern]::Pattern, [ref]$pattern)) { $pattern.Current.Value }
      }
      $child = $walker.GetFirstChild($item)
      while ($child) { $queue.Enqueue($child); $child = $walker.GetNextSibling($child) }
    }
  }
  $window = $walker.GetNextSibling($window)
}
"""


def _bare(host: str) -> str:
    try:
        host = host.lower().rstrip(".").encode("idna").decode("ascii")
    except UnicodeError:
        return ""
    return host.removeprefix("www.")


def match(texts, host: str) -> str:
    """The first text that is a link to `host`, as a complete link. Browsers leave out https:// and www."""
    for text in texts:
        found = re.fullmatch(r"(?:https://)?([^\s/?#:@\\]+)(?::443)?([/?#]\S*)?", text.strip(), re.IGNORECASE)
        if found and len(text) < 2000 and _bare(found[1]) and _bare(found[1]) == _bare(host):
            rest = found[2] or "/"
            return f"https://{host}{rest if rest.startswith('/') else '/' + rest}"
    return ""


def _texts() -> list[str]:
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    done = subprocess.run([str(SYSTEM32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", _SCRIPT],
                          env=env, capture_output=True, timeout=12, creationflags=NO_WINDOW)
    return done.stdout.decode("utf-8", "replace").splitlines()


def refused_link(host: str, read=_texts, pause: float = 1.0) -> str:
    """'' when no browser shows it, for example because only a picture inside a page was refused."""
    for _ in range(2):
        time.sleep(pause)  # the browser needs a moment to show its error page
        try:
            if link := match(read(), host):
                return link
        except (OSError, subprocess.SubprocessError):
            return ""
    return ""
