"""The functions that read scutil, alone, for the test on the code before them."""
import re,sys
s=open(sys.argv[1]).read()
f=lambda n: re.search(r'^func '+n+r'\(.*?^}\n',s,re.S|re.M)[0]
open(sys.argv[2],'w').write('// SPDX-License-Identifier: AGPL-3.0-or-later\n\npackage tundev\n\nimport (\n\t"os/exec"\n\t"strings"\n)\n\n'+'\n'.join(f(n) for n in ('scutil','entry','entries')))
