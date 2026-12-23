# MalFusion Guard

A small Windows program that watches this PC's internet connections and asks before you keep a suspicious one.

| Situation | What happens |
|---|---|
| Address is on a public list of malicious servers | Red warning, asks to block |
| Foreign address, and the program has no valid digital signature | Warning, asks to block |
| Foreign address, signed program (browsers, Windows) | Listed only |
| Someone connects to this PC with AnyDesk or UltraViewer | Red warning, offers to close or block it. The program just running is only listed |
| Another remote-access program starts (TeamViewer, RustDesk, VNC and others), or any of them under a false name | Warning, offers to close or block it |
| A website such as Google Meet starts sharing your screen or a window (Chrome, Edge and similar browsers) | Warning, offers to stop the sharing. Joining a meeting shows nothing |
| Another computer connects through Windows Remote Desktop | Red warning, opens the setting to turn it off |
| A new program without a valid signature is added to Windows startup | Warning, opens the startup settings |
| A bank or payment page is open while remote access is connected (off until you switch it on) | Red warning, offers to close the remote program |
| A new APK, EXE, DLL or SYS file arrives in Downloads (off until you switch it on) | Scanned; if suspicious or malware, offers to move it to the Recycle Bin |
| A program or browser opens a known tracking link (Grabify, IPLogger) or shortened link (bit.ly) | Guard holds the request and asks: **Block**, **View safely** or **Allow this time** |
| You click **Block** for tracking links on the Blocked page | Grabify, IPLogger and their known disguised domains cannot be opened in any browser or app on this PC |
| "Ask about every foreign address" is on | Every foreign address asks |

**Block address** adds Windows Firewall rules for that address, for all programs, after Windows asks for administrator
approval. Undo it in the Blocked tab. Nothing is ever blocked without your click.

The **Startup** page lists programs that start with Windows (registry, Startup folders, sign-in tasks, automatic services
outside the Windows folder) with their signer, and marks those worth checking. Guard does not change them itself.

## Sign in with a code

1. In Guard choose **Sign in**. It shows a code and opens the website.
2. Sign in there if asked, type the code (or click **Copy** in Guard and paste it), check the PC name and click **Allow**. Your password is never typed into Guard.
3. Files you scan with Guard appear in **History** on the website, and its warnings in **PC alerts**.

Set the website's address under **Website** on the sign-in screen (default `https://malfusionguard.vercel.app`; for a local test site use `http://127.0.0.1:8000`). Disconnect a PC on the
website under Settings > Connected PCs. Guard needs a signed-in
account: before that it shows only the sign-in screen and does **not** watch the PC. Once signed in it also works offline. It
checks every 5 minutes whether the PC was disconnected on the website, and locks if so. Firewall blocks stay after signing out.

## Ask before opening tracking links

While Guard runs, Windows is given a small rule file (PAC) that sends only the sites listed in `guard_links.py` through Guard; all
other traffic goes direct and never passes Guard. Guard holds the connection until you decide. **Block** ends it. **View safely**
ends it too and opens the MalFusion website's `/safe-view`, which opens the link for you, so the sender sees that server and not your
PC. **Allow this time** passes the connection on for two minutes. HTTPS is not decrypted: Guard sees the name of the site only, so for
secure links you paste the link on that page yourself. Switch it off on the **Blocked** page. The setting is per user, needs no
administrator and is removed when Guard closes. If another proxy is already set, Guard does not touch it and cannot ask.

## Limits

- It checks every 2 seconds and warns after a connection has started, so data may already have been sent, and very short
  connections can be missed.
- The country is where the address is registered, not necessarily where the server is. Foreign does not mean harmful.
- Only TCP connections and connected UDP sockets have a visible remote address.
- Incoming AnyDesk and UltraViewer sessions are read from those programs' own logs. A session that began before Guard was
  started or signed in is not reported, and a later version of the program may log differently.
- Guard can ask only about sites on its list. A new tracking site with an unknown name is not noticed. Programs that ignore the Windows
  proxy settings, and some VPNs, are not covered. Links are not checked while Guard is closed, paused or signed out.
- Tracking links are blocked by name in the Windows hosts file. New, unlisted or custom domains still work, and so do a browser
  or VPN that ignores the hosts file. Any website you open sees your IP address; a VPN hides it.
- For other remote-access programs it sees that they run, not whether someone is watching. Unknown or modified tools can be missed.
- Screen sharing is recognised by the browser's English sharing bar. Sharing a single tab, Firefox, browsers in another language and
  desktop apps (Zoom, Teams) are not noticed.
- Someone already controlling the PC can click Allow or close Guard. If in doubt, disconnect from the internet.
- Downloads are checked after they are complete, which takes some seconds. Nothing stops you from opening the file before
  that. Only the Downloads folder itself is watched, not archives, and files over 100 MB are skipped.
- Bank pages are recognised by the title of the open browser tab, so some are missed and an article about a bank can match.
- Tasks under `\Microsoft\`, drivers and other hidden ways to start are not listed on the Startup page.
- It is not an antivirus. It must be running to warn you; it does not start with Windows.

## Privacy

Country lookups are offline. The only downloads are block lists from abuse.ch (Feodo Tracker) and Emerging Threats. If you
sign in, files you choose to scan, new downloads if you switched that on, and each warning (program or file name, address, country, your choice) go to your MalFusion account;
other connections are never sent. The sign-in token is encrypted for your Windows user. Browser window titles are checked
for the screen-sharing bar, and for bank names only if you allow it and only during remote access. They are never saved or sent; a
screen-sharing or remote-access warning sends the website or program name, not who connected. Settings are kept in `%LOCALAPPDATA%\MalFusionGuard`.

## Build and test

```powershell
python -m pip install -r requirements.txt
python -m unittest test_guard
.\build.ps1        # creates dist\MalFusionGuard.exe
```

The .exe is not code-signed, so SmartScreen or an antivirus may warn about it.
