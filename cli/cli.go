// SPDX-License-Identifier: AGPL-3.0-or-later

// Package cli is what Novra's programs share in reading a command line:
// saying what is wrong with one, and showing the part of the usage text
// that says how it should have been. A command line is often typed on a
// phone, where the whole usage text is several screens and a keyboard may
// change what was typed.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// ErrUsage marks the errors of a command line that cannot be understood.
// What follows it in an error's text is the reason.
var ErrUsage = errors.New("usage")

// Bad returns an error for a command line that cannot be understood, with
// the reason.
func Bad(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrUsage, fmt.Sprintf(format, args...))
}

// isDash reports whether r is one of the dashes a keyboard may put where a
// minus sign was typed.
func isDash(r rune) bool {
	switch r {
	case '‐', '‑', '‒', '–', '—', '―', '−', '﹘', '﹣', '－':
		return true
	}
	return false
}

// Parse parses the flags of a command and checks the arguments after them:
// at least min and at most max, of which the first is what, in words. An
// error says what is wrong.
func Parse(fs *flag.FlagSet, args []string, min, max int, what string) error {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ErrUsage
		}
		// The flag package's words for the two slips that happen.
		reason := err.Error()
		if option, ok := strings.CutPrefix(reason, "flag provided but not defined: "); ok {
			reason = "there is no option " + option
		} else if option, ok := strings.CutPrefix(reason, "flag needs an argument: "); ok {
			reason = option + " needs a value"
		}
		return Bad("%s", reason)
	}
	rest := fs.Args()
	// An option whose minus sign became another dash is no option any
	// more, and everything after it is read as arguments.
	for _, arg := range rest {
		if r, _ := utf8.DecodeRuneInString(arg); isDash(r) {
			return Bad("%q begins with a dash that is not the minus sign; keyboards change it. Type -%s", arg, strings.TrimLeftFunc(arg, isDash))
		}
	}
	switch {
	case len(rest) > max && strings.HasPrefix(rest[max], "-"):
		return Bad("%s comes too late: options go right after the command", rest[max])
	case len(rest) > max:
		return Bad("unexpected argument %q", rest[max])
	case len(rest) < min:
		return Bad("%s is missing", what)
	}
	return nil
}

// Report writes what a command line that was not understood calls for: the
// part of the usage text about the command that was meant, or all of it if
// that cannot be told, and then, last, where it is still on the screen,
// the reason. name is the program's name as the usage text has it.
func Report(w io.Writer, name, usage string, args []string, err error) {
	io.WriteString(w, About(name, usage, args))
	reason := strings.TrimPrefix(strings.TrimPrefix(err.Error(), ErrUsage.Error()), ": ")
	if reason != "" && reason != err.Error() {
		fmt.Fprintf(w, "\n%s: %s\n", name, reason)
	}
}

// About returns the part of the usage text about the command args begin
// with: its entries, each a line that starts with the program's name and
// the command, and the lines under it. Without such entries it is the
// whole text.
func About(name, usage string, args []string) string {
	// The command is the words before the first option: one or two.
	var words []string
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") || len(words) == 2 {
			break
		}
		words = append(words, arg)
	}
	lines := strings.SplitAfter(usage, "\n")
	for ; len(words) > 0; words = words[:len(words)-1] {
		start := "  " + name + " " + strings.Join(words, " ")
		var out strings.Builder
		inside := false
		for _, line := range lines {
			switch {
			case strings.HasPrefix(line, "  "+name+" "):
				rest := strings.TrimPrefix(line, start)
				inside = rest != line && (rest == "" || rest[0] == ' ' || rest[0] == '\n')
			case !strings.HasPrefix(line, "   "):
				inside = false // a line that is not under an entry
			}
			if inside {
				out.WriteString(line)
			}
		}
		if out.Len() > 0 {
			return "usage:\n" + out.String()
		}
	}
	return usage
}
