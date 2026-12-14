// SPDX-License-Identifier: AGPL-3.0-or-later

package hostrtc

import (
	_ "embed"
)

//go:embed page.js
var script string

// Script is the page's script: novraRTC(port) speaks with the app over
// port, a MessagePort or what behaves as one.
func Script() string { return script }

// Page is the page the host's WebView loads. The app hands it a port by
// posting it the message "novra" with the port; the page speaks over it.
func Page() string {
	return "<!doctype html><meta charset=utf-8><title>novra</title><script>\n" + script +
		"\nwindow.addEventListener('message', (e) => {\n" +
		"  if (e.data === 'novra' && e.ports && e.ports[0]) novraRTC(e.ports[0]);\n" +
		"});\n</script>\n"
}
