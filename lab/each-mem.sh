#!/bin/bash
# each-mem.sh CLIENT [NET...]: what each client keeps after two minutes on the networks of each.py, into $LAB/mem, with the server "now":
# now-NET for the runs kNET, and h3 and h3held, a phone that knows HTTP/3 to be good.
cd "${LAB:-.}" && c=$1 && shift
one() { # name, flags
 d=mem/$1; shift; mkdir -p "$d/client" "$d/server"
 timeout 400 bin/netlab -client bin/client-$c -server bin/server-now -rtt 110ms -loss 0.3 -down 8 -up 1.5 -events -wait 120s -name "$d" \
  -home "$PWD/$d/client" -server-dir "$PWD/$d/server" -keep "$d/log" "$@" > "$d/txt" 2>&1
}
nets=("$@"); [ ${#nets[@]} = 0 ] && nets=(h3 h3held a a0 b e2 f1 h j1)
for n in "${nets[@]}"; do
 case $n in
 h3) one h3 -way real-true-dns -for 60s -dark server ;;
 h3held) one h3held -way real-true-dns -for 100s -shut itself-udp+itself-tcp ;;
 *) one "now-$n" -way real-true-dns -for 110s $(python3 "$(dirname "$0")/each.py" --flags "$n") ;;
 esac &
done
wait
