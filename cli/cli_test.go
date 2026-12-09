// SPDX-License-Identifier: AGPL-3.0-or-later

package cli

import (
	"bytes"
	"errors"
	"flag"
	"strings"
	"testing"
)

const usage = `usage:
  tool version                      print build information
  tool connect [-v] <link>          connect with a link
                                    and serve SOCKS5
  tool warp register [-masque]
                                    register a device
  tool warp scan <link>             find endpoints
                                    that answer
  tool warping                      not the same command

resolvers:
  192.0.2.1                         DNS over UDP
`

func flags() (*flag.FlagSet, *bool, *string) {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	return fs, fs.Bool("v", false, ""), fs.String("listen", "", "")
}

func TestParse(t *testing.T) {
	// What is in order: options first, then the arguments.
	fs, verbose, listen := flags()
	if err := Parse(fs, []string{"-v", "-listen", "127.0.0.1:1", "novra://x"}, 1, 2, "the link"); err != nil || !*verbose || *listen != "127.0.0.1:1" || fs.Arg(0) != "novra://x" {
		t.Errorf("a command line in order: %v", err)
	}

	for name, c := range map[string]struct {
		args   []string
		reason string
	}{
		"nothing where a link belongs":   {nil, "usage: the link is missing"},
		"an argument too many":           {[]string{"a", "b", "c"}, `usage: unexpected argument "c"`},
		"an option after the arguments":  {[]string{"a", "b", "-v"}, "usage: -v comes too late: options go right after the command"},
		"an option that does not exist":  {[]string{"-x", "a"}, "usage: there is no option -x"},
		"an option without its value":    {[]string{"a", "-listen"}, "usage: -listen comes too late: options go right after the command"},
		"a value that is missing":        {[]string{"-listen"}, "usage: -listen needs a value"},
		"an en dash for a minus sign":    {[]string{"\u2013v", "a"}, "usage: \"\u2013v\" begins with a dash that is not the minus sign; keyboards change it. Type -v"},
		"an em dash for two minus signs": {[]string{"a", "\u2014listen"}, "usage: \"\u2014listen\" begins with a dash that is not the minus sign; keyboards change it. Type -listen"},
		"a minus sign that is the other": {[]string{"\u2212v"}, "usage: \"\u2212v\" begins with a dash that is not the minus sign; keyboards change it. Type -v"},
	} {
		fs, _, _ := flags()
		min, max := 1, 2
		if name == "an option without its value" {
			max = 1
		}
		err := Parse(fs, c.args, min, max, "the link")
		if !errors.Is(err, ErrUsage) || err.Error() != c.reason {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Asking for help is no slip: the usage text, and no reason.
	fs, _, _ = flags()
	if err := Parse(fs, []string{"-h"}, 1, 1, "the link"); err != ErrUsage {
		t.Errorf("-h: %v", err)
	}
}

func TestAbout(t *testing.T) {
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"a command": {[]string{"connect", "-x"},
			"usage:\n  tool connect [-v] <link>          connect with a link\n                                    and serve SOCKS5\n"},
		"a command of two words": {[]string{"warp", "register", "\u2013masque"},
			"usage:\n  tool warp register [-masque]\n                                    register a device\n"},
		"the first word of two": {[]string{"warp"},
			"usage:\n  tool warp register [-masque]\n                                    register a device\n" +
				"  tool warp scan <link>             find endpoints\n                                    that answer\n"},
		"a second word that is not one": {[]string{"warp", "status"},
			"usage:\n  tool warp register [-masque]\n                                    register a device\n" +
				"  tool warp scan <link>             find endpoints\n                                    that answer\n"},
		"a command and its argument": {[]string{"connect", "novra://x", "extra"},
			"usage:\n  tool connect [-v] <link>          connect with a link\n                                    and serve SOCKS5\n"},
		"a command that is the beginning of another": {[]string{"warping", "now"}, "usage:\n  tool warping                      not the same command\n"},
		"no such command": {[]string{"frobnicate"}, usage},
		"an option alone": {[]string{"-v"}, usage},
		"nothing":         {nil, usage},
	} {
		if got := About("tool", usage, c.args); got != c.want {
			t.Errorf("%s:\n%s", name, got)
		}
	}
}

func TestReport(t *testing.T) {
	// The reason comes last, where it is still on a small screen, under
	// the part of the usage text it is about.
	var out bytes.Buffer
	Report(&out, "tool", usage, []string{"warp", "register", "x"}, Bad("unexpected argument %q", "x"))
	want := "usage:\n  tool warp register [-masque]\n                                    register a device\n\ntool: unexpected argument \"x\"\n"
	if out.String() != want {
		t.Errorf("a slip:\n%s", out.String())
	}

	// Without a reason there is the usage text and nothing else.
	out.Reset()
	Report(&out, "tool", usage, nil, ErrUsage)
	if out.String() != usage {
		t.Errorf("no arguments:\n%s", out.String())
	}
	out.Reset()
	Report(&out, "tool", usage, []string{"connect", "-h"}, ErrUsage)
	if got := out.String(); !strings.HasPrefix(got, "usage:\n  tool connect") || strings.Contains(got, "tool:") {
		t.Errorf("help for a command:\n%s", got)
	}
}
