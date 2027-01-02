#!/bin/bash
# The app on an emulator over the WebRTC way alone, by the WebView its Android came with: straight, through a relay,
# and begun before there is a network (PHASES="straight relay late"). AGAIN=1 has the network go and come three times;
# ENFORCE="1 0" goes through all once more where SELinux only warns; ASK=1 asks the app's page (over the WebView's
# DevTools, which an emulator has) what a peer connection of its own finds.
#   webview.sh APK SERVER
set -uo pipefail
PKG=app.iprodev.novra; HERE=$(cd "$(dirname "$0")/.." && pwd); WORK=$(mktemp -d); pids=(); APK=$1; SERVER=$2
trap 'for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done' EXIT
mask() { sed -E 's/\b[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\b/FOUR/g'; }
(cd "$HERE" && go build -o "$WORK/novra" github.com/iprodev/novracore/cmd/novra) || exit 1
pip install -q websocket-client > /dev/null 2>&1 || pip install -q --break-system-packages websocket-client > /dev/null
sudo ip addr add 203.0.113.20/32 dev lo; sudo ip addr add 10.0.2.2/32 dev lo 2>/dev/null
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
cat > "$WORK/asks.py" <<'P'
import json,sys,urllib.request,websocket
page=[p for p in json.load(urllib.request.urlopen('http://127.0.0.1:9222/json',timeout=10))]
print('   pages:',[(p.get('title'),p.get('url','')[:40]) for p in page])
ws=websocket.create_connection(page[0]['webSocketDebuggerUrl'],timeout=30,suppress_origin=True)
js=open(sys.argv[1]).read()
ws.send(json.dumps({'id':1,'method':'Runtime.evaluate','params':{'expression':js,'awaitPromise':True,'returnByValue':True}}))
while True:
    m=json.loads(ws.recv())
    if m.get('id')==1: break
r=m.get('result',{}); v=r.get('result',{}).get('value')
if v is None: print('   no answer:',json.dumps(r)[:600])
else:
    for k,x in json.loads(v).items():
        if isinstance(x,list): print('   %s:'%k); [print('      ',y) for y in x]
        else: print('   %s: %s'%(k,x))
P
cat > "$WORK/ask.js" <<'J'
new Promise(function (done) {
  var out = {ua: navigator.userAgent, RTCPeerConnection: typeof RTCPeerConnection, novraRTC: typeof novraRTC}, events = [], t0 = Date.now();
  var at = function () { return (Date.now() - t0) + ' ms '; };
  var over = function () { out.events = events; done(JSON.stringify(out)); };
  try {
    var pc = new RTCPeerConnection();
    pc.createDataChannel('data');
    pc.onicecandidate = function (e) { events.push(at() + 'candidate ' + (e.candidate ? e.candidate.candidate : 'null')); };
    pc.onicegatheringstatechange = function () { events.push(at() + 'gathering ' + pc.iceGatheringState); };
    pc.createOffer().then(function (o) { return pc.setLocalDescription(o); }).then(function () {
      events.push(at() + 'the offer is set');
      setTimeout(function () { out.state = pc.iceGatheringState; out.media = (pc.localDescription.sdp.match(/^m=.*/m) || [''])[0]; pc.close(); over(); }, 5000);
    }, function (e) { out.failed = String(e); over(); });
  } catch (e) { out.failed = String(e); over(); }
})
J
cat > "$WORK/one.js" <<'J'
new Promise(function (done) { done(JSON.stringify({answers: 1 + 1, visibility: document.visibilityState})); })
J
cat > "$WORK/take.sh" <<'S'
#!/system/bin/sh
from=$(date +%s%3N); n=$(echo | nc -w 60 203.0.113.20 7001 | wc -c); echo "$n $(($(date +%s%3N)-from))"
S
adb wait-for-device; adb root > /dev/null; sleep 3; adb wait-for-device
adb push "$WORK/take.sh" /data/local/tmp/take.sh > /dev/null
echo "Android $(adb shell getprop ro.build.version.release | tr -d '\r'), $(adb shell getprop ro.build.type | tr -d '\r')"; adb shell dumpsys webviewupdate | grep -i "current webview\|Valid package" | head -3
adb uninstall $PKG > /dev/null 2>&1; adb install -r "$APK" > /dev/null || exit 1
d="$WORK/s"; mkdir "$d"
"$SERVER" init -bare -config "$d/config.json" -address 10.0.2.2 -api 127.0.0.1:8882 -allow-private > /dev/null
"$SERVER" ways add webrtc -port 7882 -config "$d/config.json" > /dev/null
"$SERVER" ways add turn -port 3478 -config "$d/config.json" > /dev/null
"$SERVER" ways relay 1 add own -config "$d/config.json" || "$SERVER" ways relay -h
"$SERVER" user add phone -config "$d/config.json" > "$d/link"; link=$(grep -o 'novra://[^ ]*' "$d/link" | head -n 1)
"$SERVER" run -config "$d/config.json" > "$d/log" 2>&1 & pids+=($!)
sleep 1
for way in straight relay; do
  "$WORK/novra" profile add -dir "$d/$way" "$link" > "$d/id"; id=$(tail -n 1 "$d/id")
  python3 - "$d/$way" $way <<'P'
import json,os,sys
n=0
for root,_,files in os.walk(sys.argv[1]):
    for f in files:
        p=os.path.join(root,f)
        try: t=open(p).read(); j=json.loads(t)
        except Exception: continue
        def walk(x):
            global n
            if isinstance(x,dict):
                c=x.get('chains')
                if isinstance(c,list) and c:
                    def kind(e):
                        s=json.dumps(e); return 'other' if '"webrtc"' not in s else 'relay' if '"relays"' in s else 'straight'
                    k=[e for e in c if kind(e)==sys.argv[2]]
                    print('   ways of the link:',[kind(e) for e in c],'kept:',len(k)); x['chains']=k; n+=1
                for v in x.values(): walk(v)
            elif isinstance(x,list):
                for v in x: walk(v)
        walk(j)
        open(p,'w').write(json.dumps(j))
if not n: print('   NO CHAINS FOUND')
P
  for kv in "tun.enabled true" "socks5.listen off" "connect_on_start $id" "health.targets 203.0.113.20:7001" ${SETTINGS:+"$SETTINGS"} "log.level debug"; do "$WORK/novra" settings set -dir "$d/$way" $kv; done
done
"$SERVER" version
sdk=$(adb shell getprop ro.build.version.sdk | tr -d '\r')
for enforce in ${ENFORCE:-1}; do
  adb shell setenforce $enforce
  for way in ${PHASES:-straight relay late}; do
    store=$way; [ $way = late ] && store=straight
    echo "== $way, SELinux $(adb shell getenforce | tr -d '\r')"
    adb shell am force-stop $PKG; adb shell rm -rf /data/local/tmp/store; adb push "$d/$store" /data/local/tmp/store > /dev/null 2>&1
    adb shell "mkdir -p /data/data/$PKG/files && rm -rf /data/data/$PKG/files/novra && cp -r /data/local/tmp/store /data/data/$PKG/files/novra && chown -R \$(stat -c %u:%g /data/data/$PKG) /data/data/$PKG/files && restorecon -R /data/data/$PKG/files" 2>&1 | grep -v "file_contexts"
    if [ $way = late ]; then adb shell 'svc wifi disable; svc data disable'; sleep 4; fi
    adb logcat -c; adb shell appops set $PKG ACTIVATE_VPN allow
    if [ "$(adb shell getprop ro.build.version.sdk | tr -d '\r')" -ge 26 ]; then adb shell am start-foreground-service -n "$PKG/.NovraVpnService" > /dev/null; else adb shell am startservice -n "$PKG/.NovraVpnService" > /dev/null; fi
    if [ $way = late ]; then sleep 9; adb shell 'svc wifi enable; svc data enable'; echo "   the network is there after 9 s without one"; fi
    from=$(date +%s%3N); up=
    for _ in $(seq 1 80); do if adb logcat -d -s GoLog:V 2>/dev/null | grep -q "msg=connected"; then up=$(($(date +%s%3N)-from)); break; fi; sleep 0.5; done
    if [ -n "$up" ]; then echo "   CONNECTED in about $up ms"; sleep 2; echo "   a megabyte: $(adb shell su shell sh /data/local/tmp/take.sh | tr -d '\r') ms"; else echo "   NOT CONNECTED within 40 s"; fi
    adb logcat -d | grep "GoLog\|Novra \|chromium" | grep -i "webrtc\|data channel\|chain failed\|CONSOLE\|renderer\|msg=connected\|the network" | grep -v "PackageManager\|VariationsSeed" | cut -c20-420 | mask | sort -u | head -n 24
    if [ -n "${AGAIN:-}" ] && [ -n "$up" ]; then
      for k in 1 2 3; do
        adb logcat -c; adb shell 'svc wifi disable; svc data disable'; sleep ${OFF:-8}; adb shell 'svc wifi enable; svc data enable'; from=$(date +%s%3N); back=
        while [ $(($(date +%s%3N)-from)) -lt 60000 ]; do
          n=$(timeout 8 adb shell su shell "echo | nc -w 5 203.0.113.20 7001 | wc -c" 2>/dev/null | tr -d '\r'); if [ "${n:-0}" -gt 600000 ]; then back=$(($(date +%s%3N)-from)); break; fi; sleep 0.3
        done
        echo "   the network went for ${OFF:-8} s and came, time $k: a megabyte again after ${back:-MORE THAN 60000} ms"
        adb logcat -d -s GoLog:V | grep "webrtc\|chain failed\|msg=connected\|the way\|another network" | grep -v "used_ids\|socket_udp" | cut -c32-300 | mask | head -n 14
      done
    fi
    if [ "$way" = straight ] && [ -n "${ASK:-}" ]; then
      pid=$(adb shell pidof $PKG | tr -d '\r'); adb forward --remove-all; adb forward tcp:9222 "localabstract:webview_devtools_remote_$pid" > /dev/null
      python3 "$WORK/asks.py" "$WORK/ask.js" 2>&1 | mask | tail -n 40
    fi
    adb shell am startservice -n "$PKG/.NovraVpnService" -a "$PKG.DISCONNECT" > /dev/null 2>&1; sleep 2
  done
done
exit 0
