#!/bin/bash
# forms.sh WAY RUNS [EXTRA]: a filter that knows the CDN's name, reading it in one of three
# ways and answering in one of two, against each form alone.
way=$1 runs=$2; shift 2
cd "${LAB:-.}" # where bin/ has netlab-new, and the clients and servers built
for reads in ${READS:-first packet record}; do for ans in ${ANS:-reset page}; do for f in ${FORMS:-split disorder records}; do for r in $(seq $runs); do
 echo "bin/netlab-new -client bin/${CLIENT:-client-first} -server bin/${SERVER:-server-first} -way $way -forms $f -resets cdn.lab.test -reads $reads -answers $ans -loss 0 -rtt 100ms -for 4s -wait ${WAIT:-12s} -name '$way $reads/$ans $f #$r' $*"
done; done; done; done | xargs -d '\n' -P ${P:-4} -I{} timeout 60 bash -c '{} 2>&1 | grep -E "connected in" | sed -E "s/messages +([0-9.]+) %.*connected in ([0-9.]+) s.*/connected in \2 s, \1 % of messages/; s/time=.*level=ERROR //; s/(not connected in [0-9a-z]+): .*(reset by peer|TLS handshake).*/\1: \2/" | cut -c1-150'
