"""Desktop pop-up when something is blocked (Windows toast, macOS notification, Linux notify-send).

Runs in the background and never blocks the hook. Text is passed through environment variables,
never pasted into a script, so package names can't inject anything.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys

from . import store

_PS = r"""
$ErrorActionPreference = 'Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$t = [System.Security.SecurityElement]::Escape($env:PKGC_TITLE)
$b = [System.Security.SecurityElement]::Escape($env:PKGC_BODY)
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml("<toast><visual><binding template='ToastGeneric'><text>$t</text><text>$b</text></binding></visual><audio src='ms-winsoundevent:Notification.Default'/></toast>")
$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show([Windows.UI.Notifications.ToastNotification]::new($xml))
"""


def popup(title: str, body: str) -> bool:
    """Show a desktop notification in the background. Returns True if one was started."""
    env = dict(os.environ, PKGC_TITLE=title[:120], PKGC_BODY=body[:240])
    try:
        if os.name == "nt":
            subprocess.Popen(["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
                              "-Command", _PS], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, creationflags=0x08000000)  # CREATE_NO_WINDOW
            return True
        if sys.platform == "darwin":
            subprocess.Popen(["osascript", "-e", 'display notification (system attribute "PKGC_BODY") '
                                                 'with title (system attribute "PKGC_TITLE")'],
                             env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        if shutil.which("notify-send"):
            subprocess.Popen(["notify-send", "-u", "critical", title, body],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
    except Exception as e:
        store.log_error(f"notify: {e}")
    return False
