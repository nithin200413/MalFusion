# MalFusion Guard

A small Windows program that watches this PC's internet connections and asks before you keep a suspicious one.

| Situation | What happens |
|---|---|
| Address is on a public list of malicious servers | Red warning, asks to block |
| Foreign address, and the program has no valid digital signature | Warning, asks to block |
| Foreign address, signed program (browsers, Windows) | Listed only |
| A remote-access program starts (AnyDesk, UltraViewer, TeamViewer, RustDesk, VNC and others), even if renamed | Warning, offers to close or block it |
| Another computer connects through Windows Remote Desktop | Red warning, opens the setting to turn it off |
| "Ask about every foreign address" is on | Every foreign address asks |

**Block address** adds Windows Firewall rules for that address, for all programs, after Windows asks for administrator
approval. Undo it in the Blocked tab. Nothing is ever blocked without your click.

## Sign in with a code

1. In Guard choose **Sign in**. It shows a code and opens the website.
2. Sign in there, check that the code is the same, and approve it. Your password is never typed into Guard.
3. Files you scan with Guard appear in **History** on the website, and its warnings in **PC alerts**.

Set the website's address on the sign-in screen (default `http://127.0.0.1:8000`, a local test site). Disconnect a PC on the
website under Settings > Connected PCs. Guard needs a signed-in
account: before that it shows only the sign-in screen and does **not** watch the PC. Once signed in it also works offline. It
checks every 5 minutes whether the PC was disconnected on the website, and locks if so. Firewall blocks stay after signing out.

## Limits

- It checks every 2 seconds and warns after a connection has started, so data may already have been sent, and very short
  connections can be missed.
- The country is where the address is registered, not necessarily where the server is. Foreign does not mean harmful.
- Only TCP connections and connected UDP sockets have a visible remote address.
- It sees that a remote-access program is running, not whether someone is watching. Unknown or modified tools can be missed.
- Someone already controlling the PC can click Allow or close Guard. If in doubt, disconnect from the internet.
- It is not an antivirus. It must be running to warn you; it does not start with Windows.

## Privacy

Country lookups are offline. The only downloads are block lists from abuse.ch (Feodo Tracker) and Emerging Threats. If you
sign in, files you choose to scan and each warning (program name, address, country, your choice) go to your MalFusion account;
other connections are never sent. The sign-in token is encrypted for your Windows user. Settings are kept in `%LOCALAPPDATA%\MalFusionGuard`.

## Build and test

```powershell
python -m pip install -r requirements.txt
python -m unittest test_guard
.\build.ps1        # creates dist\MalFusionGuard.exe
```

The .exe is not code-signed, so SmartScreen or an antivirus may warn about it.
