#!/bin/bash
# The app on an emulator whose network has no IPv6, against a server here: sites that go directly and one
# that goes through the tunnel, each with addresses of both kinds, by programs of the phone. Then the phone
# goes to a network with IPv6, and back to one without, while it is connected. No address is shown.
#   scripts/android-six.sh NAME=APK...
set -uo pipefail
PKG=app.iprodev.novra; SHELL_=org.chromium.webview_shell
HERE=$(cd "$(dirname "$0")/.." && pwd); WORK=$(mktemp -d); pids=()
trap 'for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done' EXIT
mask() { sed -E 's/[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){3,}/SIX/g; s/\b[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\b/FOUR/g'; }
(cd "$HERE" && go build -o "$WORK/" github.com/iprodev/novracore/cmd/novra github.com/iprodev/novraserver/cmd/novra-server) || exit 1
"$WORK/novra-server" keygen -key "$WORK/key" > /dev/null
"$WORK/novra-server" run -zone t.example -key "$WORK/key" -listen 0.0.0.0:5399 -allow-private > "$WORK/server.log" 2>&1 & pids+=($!)
link=$("$WORK/novra-server" link -zone t.example -key "$WORK/key" -resolver 10.0.2.2:5399 -name Emulator)
store="$WORK/store"; id=$("$WORK/novra" profile add -dir "$store" "$link")
set_() { "$WORK/novra" settings set -dir "$store" "$1" "$2"; }
set_ tun.enabled true; set_ socks5.listen off; set_ connect_on_start "$id"; set_ health.targets 1.1.1.1:443
set_ routing.rules '[{"domain_suffix":["example.com","iana.org"],"action":"direct"}]'
cat > "$WORK/page.sh" <<'S'
#!/system/bin/sh
# N pages of HOST over HTTP from ADDRESS, as a program that kept the address
host=$1; at=$2; i=0
while [ $i -lt $3 ]; do
  from=$(date +%s%3N); got=$( (printf 'GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$host"; sleep 1) | nc -w 10 "$at" 80 2>/dev/null | head -n 1)
  took=$(($(date +%s%3N)-from))
  case "$got" in HTTP/1.*) echo "page $((took/1000)).$(printf %03d $((took%1000)))";; *) echo "closed 0";; esac
  i=$((i+1))
done
S
cat > "$WORK/say.py" <<'P'
import statistics,sys
got=[l.split() for l in sys.stdin.read().splitlines() if len(l.split())==2]; ok=[float(t) for r,t in got if r=='page']; bad={}
for r,_ in got:
    if r!='page': bad[r]=bad.get(r,0)+1
print('   %-64s %2d of %2d came%s%s'%(sys.argv[1],len(ok),len(got),'  median %5.0f ms, worst %5.0f'%(1000*statistics.median(ok),1000*max(ok)) if ok else '','  '+', '.join('%s x%d'%x for x in bad.items()) if bad else ''),flush=True)
P
say() { python3 "$WORK/say.py" "$1"; }
declare -A URL=([example]=https://www.example.com/ [iana]=https://www.iana.org/ [far]=https://www.cloudflare.com/cdn-cgi/trace)
declare -A WORD=([example]=Example [iana]=Internet [far]=colo=) SHOWS=([example]="Example Domain" [iana]="Internet Assigned" [far]="colo=") HOW=([example]=direct [iana]=direct [far]="through the tunnel") SIX=()
host() { echo "${URL[$1]}" | cut -d/ -f3; }
for s in example iana far; do SIX[$s]=$(dig +short AAAA "$(host $s)" @1.1.1.1 | grep : | head -n 1); done
adb wait-for-device; adb root > /dev/null; sleep 2; adb wait-for-device
adb push "$WORK/page.sh" /data/local/tmp/page.sh > /dev/null
adb shell 'pm list packages | grep -i webview; getprop ro.build.version.release' | tr '\r\n' '  '; echo
six_() { adb shell "ip -6 -o addr show dev wlan0 | grep -cv 'scope link'" | tr -d '\r'; }
network() { # with IPv6, or none: the router of the phone's Wi-Fi says there is some, or is not heard
  adb shell "while ip6tables -D INPUT -p icmpv6 --icmpv6-type 134 -j DROP 2>/dev/null; do :; done"
  [ "$1" = none ] && adb shell "ip6tables -I INPUT -p icmpv6 --icmpv6-type 134 -j DROP"
  adb shell svc wifi disable; sleep 3; adb shell svc wifi enable
  for _ in $(seq 1 60); do
    if adb shell "ip -4 -o addr show dev wlan0" | grep -q inet; then
      if [ "$1" = none ] || [ "$(six_)" -gt 0 ]; then break; fi
    fi
    sleep .5
  done
  echo "   the phone's network has $(six_) addresses of IPv6 besides the local one"
}
gives() { # whether an application is given an IPv6 address for a name
  local out; out=$(adb shell su shell "ping6 -c 1 -W 1 $(host "$1")" 2>&1 | head -n 1 | tr -d '\r')
  case "$out" in *[Uu]nknown*|*"No address"*|*"not known"*|"") echo none;; *) echo "IPv6 ($(echo "$out" | mask | cut -c1-60))";; esac
}
kept() { adb shell su shell sh /data/local/tmp/page.sh "$(host "$1")" "${SIX[$1]}" "$2" | tr -d '\r'; }
web() { # what the phone's WebView shows
  local t e; adb shell am force-stop $SHELL_; adb shell pm clear $SHELL_ > /dev/null; t=$(date +%s%3N)
  adb shell am start -n $SHELL_/.WebViewBrowserActivity -a android.intent.action.VIEW -d "${URL[$1]}" > /dev/null 2>&1
  for _ in $(seq 1 15); do
    adb shell "uiautomator dump /data/local/tmp/ui.xml > /dev/null 2>&1; cat /data/local/tmp/ui.xml" > "$WORK/ui.xml" 2>/dev/null
    if grep -q "${SHOWS[$1]}" "$WORK/ui.xml"; then echo "page $(python3 -c "print(($(date +%s%3N)-$t)/1000)")"; return; fi
    e=$(grep -o 'ERR_[A-Z_]*' "$WORK/ui.xml" | head -n 1); [ -n "$e" ] && { echo "$e 0"; return; }
    sleep .3
  done
  echo "nothing 0"; python3 -c "import re,sys; print('      on the screen:',' | '.join(t for t in re.findall(r'text=\"([^\"]+)\"',open(sys.argv[1]).read()))[:300],file=sys.stderr)" "$WORK/ui.xml"
}
for x in "$@"; do
  name=${x%%=*}; apk=${x#*=}
  adb shell am force-stop $PKG; adb uninstall $PKG > /dev/null 2>&1; adb install -r "$apk" > /dev/null || exit 1
  rm -rf "$WORK/s"; cp -r "$store" "$WORK/s"; adb shell rm -rf /data/local/tmp/novra-store; adb push "$WORK/s" /data/local/tmp/novra-store > /dev/null
  adb shell "mkdir -p /data/data/$PKG/files && rm -rf /data/data/$PKG/files/novra && cp -r /data/local/tmp/novra-store /data/data/$PKG/files/novra && chown -R \$(stat -c %u:%g /data/data/$PKG) /data/data/$PKG/files && restorecon -R /data/data/$PKG/files"
  printf '\n===== %s\n' "$name"; network none
  for s in example iana far; do for _ in 1 2 3; do web $s; done | say "without the program, the WebView, $(host $s)"; done
  adb logcat -c; adb shell appops set $PKG ACTIVATE_VPN allow; adb shell am start-foreground-service -n "$PKG/.NovraVpnService" > /dev/null
  for _ in $(seq 1 60); do adb logcat -d -s GoLog:V 2>/dev/null | grep -q "msg=connected" && break; sleep 1; done
  adb logcat -d -s GoLog:V | grep -q "msg=connected" || { echo "NOT CONNECTED"; adb logcat -d -s GoLog:V | tail -n 20 | mask; continue; }
  sleep 3; echo "   connected, on a network without IPv6"
  for s in example iana far; do echo "   an application is given of $(host $s): $(gives $s)"; done
  for s in example iana far; do
    [ -n "${SIX[$s]}" ] && kept $s 10 | say "an IPv6 address it kept, $(host $s), ${HOW[$s]}"
    for _ in 1 2 3 4 5 6; do web $s; done | say "the WebView, $(host $s), ${HOW[$s]}"
  done
  network some; sleep 8; echo "   on a network that has IPv6, as the phone knows"
  for s in example iana far; do echo "   an application is given of $(host $s): $(gives $s)"; done
  network none; echo "   back on one without, from the first moment on"
  for s in example iana far; do echo "   an application is given of $(host $s): $(gives $s)"; done
  for _ in 1 2 3; do for s in example iana; do web $s; done; done | say "the WebView, both sites that go directly, by turns"
  for s in example iana; do kept $s 10 | say "an IPv6 address it kept, $(host $s), direct"; done
  sleep 45; echo "   a minute later"
  for s in example iana far; do echo "   an application is given of $(host $s): $(gives $s)"; done
  for _ in 1 2 3; do for s in example iana; do web $s; done; done | say "the WebView, both sites that go directly, by turns"
  adb logcat -d -s GoLog:V | grep -E 'another network|ipv6=|no network' | sed -E 's/.*(level=)/      \1/' | mask | cut -c1-220 | tail -n 8
  adb shell am start-service -n "$PKG/.NovraVpnService" -a "$PKG.DISCONNECT" > /dev/null; sleep 3
done
exit 0
