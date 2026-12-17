// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"compress/gzip"
	"net/http"
	"strings"
	"sync"
)

// gzipFrom is how long an answer must grow before it is compressed: below
// it, compressing gains less than it costs.
const gzipFrom = 1400

var gzipWriters = sync.Pool{New: func() any {
	w, _ := gzip.NewWriterLevel(nil, gzip.BestSpeed)
	return w
}}

// serveCompressed serves r with h, its answer compressed with gzip when the
// asker takes it and the answer is long enough to gain by it. A panel asks
// for all of a server's users every half minute: 10,000 users are about
// 2 MB as they are.
func serveCompressed(w http.ResponseWriter, r *http.Request, h http.Handler) {
	if !acceptsGzip(r.Header.Get("Accept-Encoding")) {
		h.ServeHTTP(w, r)
		return
	}
	w.Header().Add("Vary", "Accept-Encoding")
	g := &gzipped{ResponseWriter: w}
	defer g.finish()
	h.ServeHTTP(g, r)
}

func acceptsGzip(v string) bool {
	for part := range strings.SplitSeq(v, ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
			continue
		}
		// "gzip;q=0" says no.
		q := strings.ReplaceAll(params, " ", "")
		return q != "q=0" && q != "q=0.0" && q != "q=0.00" && q != "q=0.000"
	}
	return false
}

// gzipped holds an answer back until it is long enough to compress, or
// ends short and goes as it is.
type gzipped struct {
	http.ResponseWriter
	status int
	held   []byte
	gz     *gzip.Writer
	plain  bool
}

func (g *gzipped) WriteHeader(status int) {
	if g.status == 0 {
		g.status = status
	}
}

func (g *gzipped) Write(p []byte) (int, error) {
	if g.status == 0 {
		g.status = http.StatusOK
	}
	switch {
	case g.gz != nil:
		return g.gz.Write(p)
	case g.plain:
		return g.ResponseWriter.Write(p)
	}
	g.held = append(g.held, p...)
	if len(g.held) < gzipFrom {
		return len(p), nil
	}
	h := g.Header()
	if h.Get("Content-Encoding") != "" || g.status < 200 || g.status == http.StatusNoContent || g.status == http.StatusNotModified {
		g.plain = true
		g.ResponseWriter.WriteHeader(g.status)
		_, err := g.ResponseWriter.Write(g.held)
		g.held = nil
		return len(p), err
	}
	h.Set("Content-Encoding", "gzip")
	h.Del("Content-Length")
	g.ResponseWriter.WriteHeader(g.status)
	g.gz = gzipWriters.Get().(*gzip.Writer)
	g.gz.Reset(g.ResponseWriter)
	_, err := g.gz.Write(g.held)
	g.held = nil
	return len(p), err
}

func (g *gzipped) finish() {
	if g.gz != nil {
		g.gz.Close()
		g.gz.Reset(nil)
		gzipWriters.Put(g.gz)
		g.gz = nil
		return
	}
	if g.plain {
		return
	}
	if g.status != 0 {
		g.ResponseWriter.WriteHeader(g.status)
	}
	if len(g.held) > 0 {
		g.ResponseWriter.Write(g.held)
	}
}
