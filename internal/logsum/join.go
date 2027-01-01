// SPDX-License-Identifier: AGPL-3.0-or-later

package logsum

import (
	"fmt"
	"strings"
)

// Join is errors.Join, but that its text says once what several of errs say, with how many:
// one that failed the same way towards each of nine addresses says so nine times otherwise.
func Join(errs ...error) error {
	var j joined
	for _, err := range errs {
		if err != nil {
			j = append(j, err)
		}
	}
	if len(j) == 0 {
		return nil
	}
	return j
}

type joined []error

func (j joined) Unwrap() []error { return j }

func (j joined) Error() string {
	var texts []string
	often := map[string]int{}
	for _, err := range j {
		text := err.Error()
		if often[text]++; often[text] == 1 {
			texts = append(texts, text)
		}
	}
	for i, text := range texts {
		if n := often[text]; n > 1 {
			texts[i] = fmt.Sprintf("%s (%d times)", text, n)
		}
	}
	return strings.Join(texts, "\n")
}
