"""What macOS says of a network's resolvers while its services are given another. Addresses are
shown as names given in turn, but those written here."""
import re,subprocess,time
OURS,NEW='198.18.110.2','192.0.2.53'
seen={OURS:'OURS',NEW:'NEW'}
def mask(s):
    s=re.sub(r'\b\d+\.\d+\.\d+\.\d+\b',lambda m:seen.setdefault(m[0],'IP%d'%len(seen)),s)
    return re.sub(r'\b[0-9a-fA-F]{0,4}:[0-9a-fA-F:]{3,}(%\w+)?',lambda m:seen.setdefault(m[0],'SIX%d'%len(seen)),s)
def sh(*a,inp=None):
    t=time.time(); p=subprocess.run(a,input=inp,capture_output=True,text=True)
    return p.stdout+p.stderr,time.time()-t
def say(title,s,took=None): print('--- %s%s\n%s'%(title,'' if took is None else ' (%.0f ms)'%(took*1000),mask(s).rstrip()),flush=True)
def scutil(*lines): return sh('scutil',inp='\n'.join(('open',)+lines+('quit',''))) 
def show(key):
    out,took=scutil('show '+key); say('show '+re.sub(r'[0-9A-F]{8}-[0-9A-F-]{27}','UUID',key),re.sub(r'[0-9A-F]{8}-[0-9A-F-]{27}','UUID',out),took); return out
def everything(title):
    print('\n==== '+title,flush=True)
    g=show('State:/Network/Global/IPv4'); show('State:/Network/Global/DNS')
    ps=re.search(r'PrimaryService : (\S+)',g)[1]
    show('State:/Network/Service/%s/DNS'%ps); show('Setup:/Network/Service/%s/DNS'%ps); show('Setup:/Network/Service/%s'%ps)
    say('/etc/resolv.conf',''.join(l for l in open('/etc/resolv.conf') if not l.startswith('#')))
    return ps
say('system',sh('sw_vers')[0])
say('services',sh('networksetup','-listallnetworkservices')[0])
ps=everything('as it is')
name=re.search(r'UserDefinedName : (.+)',scutil('show Setup:/Network/Service/%s'%ps)[0])[1]
print('the primary service is',name)
say('its resolvers, set by hand',sh('networksetup','-getdnsservers',name)[0])
iface=re.search(r'PrimaryInterface : (\S+)',scutil('show State:/Network/Global/IPv4')[0])[1]
say('ipconfig getoption',*sh('ipconfig','getoption',iface,'domain_name_server'))
out,took=scutil('list State:/Network/Service/[^/]+/DNS'); say('list of services with resolvers',re.sub(r'[0-9A-F]{8}-[0-9A-F-]{27}','UUID',out),took)
was=scutil('show State:/Network/Service/%s/DNS'%ps)[0]
print(sh('networksetup','-setdnsservers',name,OURS)[0])
for wait in (0,0.1,0.3,1): time.sleep(wait); say('/etc/resolv.conf after %.1f s'%wait,''.join(l for l in open('/etc/resolv.conf') if not l.startswith('#')))
everything('with ours set on the service')
# Another network, as far as its resolvers go: what its DHCP server would have said.
print(scutil('d.init','d.add ServerAddresses * '+NEW,'set State:/Network/Service/%s/DNS'%ps)[0])
time.sleep(1)
everything('on another network')
say('ipconfig getoption',*sh('ipconfig','getoption',iface,'domain_name_server'))
# As it was: DHCP asks again.
print(sh('networksetup','-setdnsservers',name,'Empty')[0]); print(sh('ipconfig','set',iface,'DHCP')[0]); time.sleep(4)
everything('put back')
