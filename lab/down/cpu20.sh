#!/bin/bash
# cpu20.sh KIND BUILD...: twenty phones on each build in turn, the server's processor over 26 s in the midst, for each GB that came
cd "${LAB:-.}"; k=$1; shift
for b in "$@"; do
  ./bin/netlab -client $PWD/bin/client-$b -server $PWD/bin/server-$b -kinds $k -name cpu-$b -phones 20 -rtt 100ms -down 20 -up 20 -loss 0 -half-loss 1 -for 40s -wait 60s > /tmp/cpu-$b.txt 2>&1 &
  sleep 15; pid=$(pgrep -f "bin/server-$b run" | head -1)
  s(){ awk '{print $14+$15}' /proc/$pid/stat; awk '/lab0/{print $10}' /proc/$pid/net/dev; }
  a=($(s)); sleep 26; c=($(s)); wait
  python3 -c "print('$k $b','%.2f s for each GB sent'%((${c[0]}-${a[0]})/100/((${c[1]}-${a[1]})/1e9)),'%.0f KB/s'%((${c[1]}-${a[1]})/26e3), open('/tmp/cpu-$b.txt').read().split('the server: ')[1].split(';')[0])"
done
