# MalFusion Guard

A small Windows program that watches this PC's internet connections and asks before you keep a suspicious one.

| Situation | What happens |
|---|---|
| Address is on a public list of malicious servers | Red warning, asks to block |
| Foreign address, and the program has no valid digital signature | Warning, asks to block |
| Foreign address, signed program (browsers, Windows) | Listed only |
| Someone connects to this PC with AnyDesk, UltraViewer or RustDesk, or is already connected when Guard starts | Red warning, offers to close or block it. The program just running is only listed |
| Another remote-access program starts (TeamViewer, VNC and others), or any of them under a false name | Warning, offers to close or block it |
| A website such as Google Meet starts sharing your screen or a window (Chrome, Edge and similar browsers) | Warning, offers to stop the sharing. Joining a meeting shows nothing |
| Another computer connects through Windows Remote Desktop | Red warning, opens the setting to turn it off |
| A new program without a valid signature is added to Windows startup | Warning, opens the startup settings |
| A bank or payment page is open while remote access is connected (off until you switch it on) | Red warning, offers to close the remote program |
| A new APK, EXE, DLL or SYS file arrives in Downloads (off until you switch it on) | Scanned; if suspicious or malware, offers to move it to the Recycle Bin |
| A program or browser opens a known tracking link (Grabify, IPLogger) or shortened link (bit.ly) | Guard holds the request and asks: **Block**, **View safely** or **Allow this time** |
| You click **Block** for tracking links on the Blocked page | Grabify, IPLogger and their known disguised domains cannot be opened in any browser or app on this PC. Changes the Windows hosts file, so Windows asks for administrator approval |
| "Ask about every foreign address" is on | Every foreign address asks |

## When an alert appears, and when not

Alerts open in one window in the corner of the screen where the mouse is. Every open alert is visible there at the same time, the most
urgent one in full and the others as bars above it. Guard puts the window in front again every second without taking the keyboard
away. If something still covers it (a game in full screen), Windows shows a notification and the icon next to the clock has a red dot.

| You choose | What happens when it occurs again |
|---|---|
| Nothing yet | It joins the open alert |
| **Allow this time** (address) | Quiet for at least an hour, and after that until the program is closed. Then Guard asks again |
| **Allow this time** (remote session, screen sharing) | The next session or sharing is a new alert |
| **Allow this time** (link) | The site passes for two minutes, then Guard asks again |
| **Always allow** | No more alerts for it, until **Forget my Allow choices** under Settings |
| **Block address** | The program gets a new alert if it contacts another suspicious address |
| Closing the alert | It comes back after 10 minutes if it is still going on. A link is blocked. Double-click it under **Recent warnings** to open it at once |

The **Connections** page says for every connection whether there was an alert and, if not, why. **Show a test alert** under Settings
checks the window and the sound. Every check runs on its own, so a slow or failing one does not stop the others; if one does not work
for a minute, the overview says **Protection is not complete** and names it. Errors are written to `errors.log` in Guard's settings folder.

**Block address** adds Windows Firewall rules for that address, for all programs, after Windows asks for administrator
approval. Undo it in the Blocked tab. Nothing is ever blocked without your click.

The **Startup** page lists programs that start with Windows (registry, Startup folders, sign-in tasks, automatic services
outside the Windows folder) with their signer, and marks those worth checking. Guard does not change them itself.

## Sign in

1. In Guard choose **Sign in**. It opens the website in your browser.
2. Sign in there if asked and click **Allow**. The browser hands the approval back to Guard, which continues by itself. Your password
   is never typed into Guard. If that does not work, or you want to use another device, choose **Use a code instead** and type the
   code on the website under `/device`.
3. Files you scan with Guard appear in **History** on the website, and its warnings in **PC alerts**.

The website's address is fixed (`SITE` in `guard_core.py`; change it there for a local test site). Disconnect a PC on the
website under Settings > Connected PCs. Guard needs a signed-in
account: before that it shows only the sign-in screen and does **not** watch the PC. Once signed in it also works offline. It
checks every 5 minutes whether the sign-in still counts, and locks if not. A sign-in ends 30 days after it was made, when Guard did not
run for 14 days, when your password changes, or when you disconnect the PC. Guard then shows a Windows notification, because it stops watching. Firewall blocks stay after signing out.

## Install, tray and updates

The first start offers to install Guard for your Windows account: a copy in `%LOCALAPPDATA%\Programs\MalFusion Guard`, a Start menu
entry and an entry under Installed apps, where you can remove it. No administrator is needed. **No** runs it from where it is.

Closing the window keeps Guard running next to the clock; right-click the icon to quit. Under **Settings** you can let it start with
Windows, switch automatic updates off, turn on the **Light theme**, or choose **Look for updates**. Switches are saved at once, and an update keeps all settings. When a
new version is ready, Guard asks before it restarts; if its window is closed it updates by itself.

Every 6 hours Guard asks the MalFusion website for new tracking-link names and a newer version. An update is installed only when it
comes from this project's GitHub releases, has exactly the size and SHA-256 the website names, and passes a trial start. This trusts
the website and the GitHub repository, and the website is deployed from that repository: whoever controls the GitHub account could send
an update. Only a code-signing certificate would add an independent check. Protect both accounts with two-step verification. Versions before 2.0.0 cannot update
themselves: replace them once by hand.

## Ask before opening tracking links

While Guard runs, Windows is given a small rule file (PAC) that sends only the sites listed in `guard_links.py` through Guard; all
other traffic goes direct and never passes Guard. Guard holds the connection until you decide. **Block** ends it. **View safely**
ends it too and opens the MalFusion website's `/safe-view`, which opens the link for you, so the sender sees that server and not your
PC. **Allow this time** passes the connection on for two minutes. HTTPS is not decrypted: Guard sees the name of the site only. For
a secure link it therefore reads the link from the browser's address bar after your click on **View safely**, and uses it only when it
belongs to the stopped site. If it is not there, you paste the link on that page yourself. Switch it off on the **Blocked** page. The setting is per user, needs no
administrator and is removed when Guard closes. While another proxy is set, Guard does not touch it and cannot ask; the **Blocked** page
says so, and Guard starts asking by itself once that proxy is gone.

## Limits

- It checks every 1 to 2 seconds (a program it does not know yet also needs a signature check, usually 1 to 4 seconds) and warns after a connection has started, so data may already have been sent, and very short
  connections can be missed.
- The country is where the address is registered, not necessarily where the server is. Foreign does not mean harmful.
  Your own country is taken from the region chosen in Windows.
- Only TCP connections and connected UDP sockets have a visible remote address.
- Incoming AnyDesk and UltraViewer sessions are read from those programs' own logs, RustDesk sessions from the extra process it
  starts for them. A later version of these programs may behave differently.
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
- It is not an antivirus. It must be running to warn you: let it start with Windows, and close its window instead of quitting it.

## Privacy

Country lookups are offline. The only downloads are block lists from abuse.ch (Feodo Tracker) and Emerging Threats, and
the link names and updates from the MalFusion website and GitHub. If you
sign in, files you choose to scan, new downloads if you switched that on, and each warning (program or file name, address, country, your choice) go to your MalFusion account;
other connections are never sent. The sign-in token is encrypted for your Windows user. Browser window titles are checked
for the screen-sharing bar, and for bank names only if you allow it and only during remote access. They are never saved or sent. Only after you click
**View safely** for a secure link, Guard reads the address bar and the other text fields of every open browser window (not of the web pages), for up to a few
seconds, to find the link of the stopped site. Everything else it reads there is dropped at once; only that link goes to the website. A
screen-sharing or remote-access warning sends the website or program name, not who connected. Settings are kept in `%LOCALAPPDATA%\MalFusionGuard`.

## Build and test

```powershell
python -m pip install -r requirements.txt
python -m unittest test_guard      # on Linux or macOS the tests that need Windows are skipped (guard_os.py)
.\build.ps1                       # creates dist\MalFusionGuard.exe and updates guard_info.json for the website
.\build.ps1 -NoInfo               # only the .exe, for trying something out
.\build.ps1 -Thumbprint <sha1>    # also signs it with a code-signing certificate from your Windows store
```

Without a certificate SmartScreen or an antivirus may warn about the .exe.

## Release a new version

1. Raise `VERSION` in `guard_install.py`, run the tests and `.\build.ps1`.
2. On GitHub create the release `guard-v<version>`, mark it as latest, and upload **exactly** that `dist\MalFusionGuard.exe`.
3. Then commit and push, including `apps/devices/guard_info.json`. Installed copies update themselves within about 6 hours.

Building again gives a different file, so after another build both the upload and `guard_info.json` must be replaced.
