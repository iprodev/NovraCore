#!/bin/bash
# The app on an emulator, over the WebRTC way alone, which its WebView opens: a megabyte through a line that loses
# packets, from servers of several versions by turns.
#   android.sh APK NAME=SERVER...
set -uo pipefail
PKG=app.iprodev.novra; HERE=$(cd "$(dirname "$0")/../.." && pwd); WORK=$(mktemp -d); pids=(); APK=$1; shift
trap 'for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done' EXIT
mask() { sed -E 's/\b[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\b/FOUR/g'; }
(cd "$HERE" && go build -o "$WORK/novra" github.com/iprodev/novracore/cmd/novra && cp scripts/rtc/line.go.txt "$WORK/line.go" && go build -o "$WORK/line" "$WORK/line.go") || exit 1
sudo ip addr add 203.0.113.20/32 dev lo
cat > "$WORK/gives.py" <<'P'
import socket,threading
s=socket.create_server(('203.0.113.20',7001),backlog=64)
def one(c):
    try: c.sendall(bytes(1<<20)); c.shutdown(socket.SHUT_WR); c.settimeout(60); c.recv(1)
    except OSError: pass
    c.close()
while True: threading.Thread(target=one,args=(s.accept()[0],),daemon=True).start()
P
python3 "$WORK/gives.py" & pids+=($!)
cat > "$WORK/take.sh" <<'S'
#!/system/bin/sh
from=$(date +%s%3N); n=$(echo | nc -w 60 203.0.113.20 7001 | wc -c); echo "$n $(($(date +%s%3N)-from))"
S
adb wait-for-device; adb root > /dev/null; sleep 2; adb wait-for-device
adb push "$WORK/take.sh" /data/local/tmp/take.sh > /dev/null
adb shell 'dumpsys package com.android.webview com.google.android.webview | grep versionName | head -n 1; getprop ro.build.version.release' | tr '\r\n' '  '; echo
adb uninstall $PKG > /dev/null 2>&1; adb install -r "$APK" > /dev/null || exit 1
echo 0 > "$WORK/loss"; port=7882; names=()
for x in "$@"; do
  name=${x%%=*}; bin=${x#*=}; names+=("$name"); d="$WORK/$name"; mkdir "$d"
  "$bin" init -bare -config "$d/config.json" -address 10.0.2.2 -api 127.0.0.1:$((port+1000)) -allow-private > /dev/null
  "$bin" ways add webrtc -port $port -config "$d/config.json" > /dev/null
  python3 - "$d/config.json" $port <<'P'
import json,sys
f=sys.argv[1]; c=json.load(open(f)); w=[i for i in c['inbounds'] if i['type']=='webrtc'][0]; w['listen']='127.0.0.1:'+sys.argv[2]; w['address']='10.0.2.2:%d'%(int(sys.argv[2])+100)
json.dump(c,open(f,'w'),indent=1)
P
  link=$("$bin" user add phone -config "$d/config.json" | grep -o 'novra://[^ ]*' | head -n 1)
  "$bin" run -config "$d/config.json" > "$d/log" 2>&1 & pids+=($!)
  "$WORK/line" -listen 0.0.0.0:$((port+100)) -to 127.0.0.1:$port -loss "$WORK/loss" & pids+=($!)
  id=$("$WORK/novra" profile add -dir "$d/store" "$link")
  for kv in "tun.enabled true" "socks5.listen off" "connect_on_start $id" "health.targets 203.0.113.20:7001" ${SETTINGS:+"$SETTINGS"} "log.level debug"; do "$WORK/novra" settings set -dir "$d/store" $kv; done
  "$bin" version
  port=$((port+1))
done
for round in ${ROUNDS:-1 2}; do
  for name in "${names[@]}"; do
    d="$WORK/$name"; echo 0 > "$WORK/loss"
    adb shell am force-stop $PKG; adb shell rm -rf /data/local/tmp/store; adb push "$d/store" /data/local/tmp/store > /dev/null
    adb shell "mkdir -p /data/data/$PKG/files && rm -rf /data/data/$PKG/files/novra && cp -r /data/local/tmp/store /data/data/$PKG/files/novra && chown -R \$(stat -c %u:%g /data/data/$PKG) /data/data/$PKG/files && restorecon -R /data/data/$PKG/files"
    adb logcat -c; adb shell appops set $PKG ACTIVATE_VPN allow; adb shell am start-foreground-service -n "$PKG/.NovraVpnService" > /dev/null
    for _ in $(seq 1 60); do adb logcat -d -s GoLog:V 2>/dev/null | grep -q "msg=connected" && break; sleep 1; done
    adb logcat -d -s GoLog:V | grep -q "msg=connected" || { echo "$name: NOT CONNECTED"; adb logcat -d | grep -i "novra\|AndroidRuntime\|GoLog\|flutter\|chromium\|vpn" | grep -v "PackageManager\|dex2oat\|Duplicate id\|NetworkRequest\|installd\|DexOpt" | tail -n 90 | cut -c1-260 | mask; adb shell dumpsys activity services $PKG | head -n 30; tail -n 5 "$d/log" | mask; continue; }
    adb logcat -d -s GoLog:V | grep -q "the device's own WebRTC opens the data channels" || echo "   not by the WebView's WebRTC"
    sleep 2
    for loss in 0 2 5 10; do
      echo $loss > "$WORK/loss"; sleep 1; n=3; [ $loss = 10 ] && n=2
      took=(); for _ in $(seq $n); do read -r got ms < <(adb shell su shell sh /data/local/tmp/take.sh | tr -d '\r'); if [ "$got" = 1048576 ]; then took+=("$(python3 -c "print('%.2f'%($ms/1000))")"); else took+=("only $got bytes in $ms ms"); fi; done
      printf '   %-8s round %d, %2d %% lost: a megabyte in %s s\n' "$name" $round $loss "$(IFS=,; echo "${took[*]}" | sed 's/,/, /g')"
    done
    echo 0 > "$WORK/loss"; adb shell am start-service -n "$PKG/.NovraVpnService" -a "$PKG.DISCONNECT" > /dev/null; sleep 3
  done
done
exit 0
