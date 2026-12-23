"""Block links that secretly record who opens them (Grabify, IPLogger and their disguised domains).

The names are pointed at nowhere in the Windows hosts file, so no browser or app on this PC can reach them. Windows
asks for administrator approval. Guard only ever touches its own marked lines in that file.
"""

from __future__ import annotations

import base64
import re
import time
from pathlib import Path

from guard_core import SYSTEM32, run_as_admin

HOSTS = SYSTEM32 / "drivers" / "etc" / "hosts"
POWERSHELL = SYSTEM32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"
START, END = "# MalFusion Guard: IP loggers - start", "# MalFusion Guard: IP loggers - end"
# Source of the names: github.com/piperun/iploggerfilter (Grabify and IPLogger sections). Ordinary link shorteners are
# left out on purpose: blocking those would break normal links.
_NAMES = """
grabify.link grabify.org grabify.icu unl.one leancoding.co spottyfly.com stopify.co yoütu.be starbucksiswrong.com
starbucksisbadforyou.com bucks.as discörd.com minecräft.com disçordapp.com rëddït.com särahah.eu särahah.pl freegiftcards.co
xda-developers.us xda-developers.io quickmessage.us fortnight.space fortnitechat.site youshouldclick.us joinmy.site crabrave.pw
catsnthing.com catsnthings.fun lovebird.guru trulove.guru dateing.club otherhalf.life shrekis.life datasig.io datauth.io
headshot.monster gaming-at-my.best progaming.monster yourmy.monster screenshare.host imageshare.best screenshot.best
gamingfun.me curiouscat.club mymassive.yachts stonks.boats stonks.fun toes.beauty barefoot.pics shareit.pics gamer.tattoo
shipment.website imagevault.cloud sugma.mom yum.mom plz.life massive.mom massive.boats mymassive.store mymassive.top gamer.hair
photovault.pics bathtub.pics foot.wiki thisdomainislong.lol gamergirl.pro picshost.pics pichost.pics imghost.pics imagehost.pics
toldyouso.lol toldyouso.pics screenshare.pics myprivate.pics noodshare.pics watches-my.stream
iplogger.org iplogger.com iplogger.ru iplogger.info iplogger.us 2no.co yip.su mapper.info ezstat.ru 02ip.ru iplo.ru iplis.ru
ipgrabber.ru ipgraber.ru
"""
DOMAINS = tuple(name.encode("idna").decode("ascii") for name in _NAMES.split())
# These hide where a link leads, so they can hide a logger too. Guard only asks about them (guard_ask.py).
SHORTENERS = ("adf.ly", "bc.vc", "bit.do", "bit.ly", "bitly.com", "buff.ly", "cutt.ly", "goo.su", "is.gd", "ouo.io", "ow.ly", "rb.gy",
              "rebrand.ly", "s.id", "shorte.st", "shorturl.at", "soo.gd", "surl.li", "t.ly", "tiny.cc", "tinyurl.com", "tldr.ly", "v.gd")


def blocked(hosts: Path = HOSTS) -> bool:
    """Read back from the hosts file itself. False also when an older, shorter list is in place."""
    try:
        text = hosts.read_text(encoding="latin-1")
    except OSError:
        return False
    names = set(re.findall(r"^0\.0\.0\.0[ \t]+(\S+)", text, re.M))
    return names.issuperset(DOMAINS)


def present(hosts: Path = HOSTS) -> bool:
    try:
        return START in hosts.read_text(encoding="latin-1")
    except OSError:
        return False


def script(block: bool, hosts: Path = HOSTS) -> str:
    """Everything the administrator step needs is inside the command, so no other program can swap a file under it."""
    quoted = str(hosts).replace("'", "''")
    names = " ".join(DOMAINS) if block else ""
    return f"""$ErrorActionPreference='Stop'
$p='{quoted}'; $e=[Text.Encoding]::GetEncoding(28591); $t=''
if(Test-Path -LiteralPath $p){{ $t=[IO.File]::ReadAllText($p,$e); $f=Get-Item -LiteralPath $p -Force; if($f.IsReadOnly){{$f.IsReadOnly=$false}} }}
$t=[regex]::Replace($t,'(?ms)^{re.escape(START)}.*?^{re.escape(END)}(\\r?\\n|\\z)','')
$n='{names}'
if($n){{ if($t -and -not $t.EndsWith("`n")){{$t+="`r`n"}}
$l=@('{START}'); foreach($d in $n.Split(' ')){{ foreach($h in $d,"www.$d"){{ $l+="0.0.0.0 $h"; $l+=":: $h" }} }}
$l+='{END}'; $t+=($l -join "`r`n")+"`r`n" }}
[IO.File]::WriteAllText($p,$t,$e)
ipconfig /flushdns | Out-Null
exit 0"""


def arguments(block: bool, hosts: Path = HOSTS) -> str:
    code = base64.b64encode(script(block, hosts).encode("utf-16-le")).decode("ascii")
    return f"-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand {code}"


def change(block: bool, wait: float = 20.0) -> bool:
    """True only when the hosts file really shows the change."""
    def done():
        return blocked() if block else not present()
    if done():
        return True
    if not run_as_admin(arguments(block), POWERSHELL):
        return False
    deadline = time.monotonic() + wait
    while not done():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.5)
    return True
