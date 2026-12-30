#!/usr/bin/env python3
"""build.py NAME CORE [OUT]: the client of the core at CORE, as OUT/client-NAME (OUT: /tmp/sleep), with a clock that netlab
can hold (-sleep). Go's own runtime is changed for it with -overlay, and nothing in the Go there is: where the program is
told of a file (NOVRA_LAB_HELD), it takes off its clock how long that says that the machine slept. Its timers go by the
same clock. For linux/amd64."""
import json, os, subprocess, sys

name, core = sys.argv[1], os.path.abspath(sys.argv[2])
out = os.path.abspath(sys.argv[3]) if len(sys.argv) > 3 else '/tmp/sleep'
made = os.path.join(out, 'overlay')
os.makedirs(made, exist_ok=True)
runtime = subprocess.check_output(['go', 'env', 'GOROOT'], text=True, cwd=core).strip() + '/src/runtime/'


def change(file, *pairs):
    s = open(runtime + file).read()
    for old, new in pairs:
        if s.count(old) != 1:
            sys.exit(f'{file} of this Go is not as this script knows it: {old!r}')
        s = s.replace(old, new)
    open(os.path.join(made, file), 'w').write(s)


change('time_nofake.go',
       ('import "unsafe"\n', 'import (\n\t"internal/runtime/atomic"\n\t"unsafe"\n)\n'),
       ('func nanotime() int64 {\n\treturn nanotime1()\n}\n', '''func nanotime() int64 {
	if p := labHeld; p != nil {
		return nanotime1() - atomic.Loadint64(p)
	}
	return nanotime1()
}

// labHeld points at how long the machine has slept.
//
//go:linkname labHeld
var labHeld *int64
'''))
change('time_linux_amd64.s', ('time·now<ABIInternal>', '·labNow<ABIInternal>'))
change('timeasm.go',
       ('import _ "unsafe"\n', 'import (\n\t"internal/runtime/atomic"\n\t_ "unsafe"\n)\n\nfunc labNow() (sec int64, nsec int32, mono int64)\n'),
       ('func time_now() (sec int64, nsec int32, mono int64)\n', '''func time_now() (sec int64, nsec int32, mono int64) {
	sec, nsec, mono = labNow()
	if p := labHeld; p != nil {
		mono -= atomic.Loadint64(p)
	}
	return sec, nsec, mono
}
'''))
open(os.path.join(made, 'zz_lab.go'), 'w').write('''package main

import (
	"os"
	"syscall"
	"unsafe"
)

//go:linkname labHeld runtime.labHeld
var labHeld *int64

func init() {
	path := os.Getenv("NOVRA_LAB_HELD")
	if path == "" {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		panic(err)
	}
	b, err := syscall.Mmap(int(f.Fd()), 0, 4096, syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		panic(err)
	}
	labHeld = (*int64)(unsafe.Pointer(&b[0]))
}
''')
overlay = {runtime + f: os.path.join(made, f) for f in ('time_nofake.go', 'time_linux_amd64.s', 'timeasm.go')}
overlay[core + '/cmd/novra/zz_lab.go'] = os.path.join(made, 'zz_lab.go')
file = os.path.join(out, f'overlay-{name}.json')
json.dump({'Replace': overlay}, open(file, 'w'), indent=1)
subprocess.run(['go', 'build', '-trimpath', '-overlay', file, '-o', os.path.join(out, 'client-' + name), './cmd/novra'], cwd=core, check=True,
               env=dict(os.environ, GOWORK='off', CGO_ENABLED='0'))
print(os.path.join(out, 'client-' + name))
