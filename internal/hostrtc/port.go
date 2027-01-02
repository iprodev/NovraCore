// SPDX-License-Identifier: AGPL-3.0-or-later

package hostrtc

import (
	"encoding/base64"
	"encoding/json"
)

// Port is a Host that is the page (Page) in a WebView, spoken to in its
// JSON over a port: post sends the page a message, and what the page
// sends back is given to Told. The app only passes messages on.
type Port struct {
	post   func(string) error
	Bridge *Bridge
}

// NewPort returns a Port that posts with post.
func NewPort(post func(message string) error) *Port {
	p := &Port{post: post}
	p.Bridge = New(p)
	return p
}

func (p *Port) send(m map[string]any) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return p.post(string(b))
}

func (p *Port) Open(id int64, answer, servers string) error {
	return p.send(map[string]any{"op": "open", "id": id, "answer": answer, "servers": servers})
}

func (p *Port) Send(id, seq int64, data []byte) error {
	return p.send(map[string]any{"op": "send", "id": id, "seq": seq, "data": base64.StdEncoding.EncodeToString(data)})
}

func (p *Port) Close(id int64) { p.send(map[string]any{"op": "close", "id": id}) }

// Told takes a message the page sent.
func (p *Port) Told(message string) {
	var m struct {
		Op      string `json:"op"`
		ID      int64  `json:"id"`
		Seq     int64  `json:"seq"`
		Data    string `json:"data"`
		Failure string `json:"failure"`
		Unable  bool   `json:"unable"`
		Text    string `json:"text"`
	}
	if json.Unmarshal([]byte(message), &m) != nil {
		return
	}
	switch m.Op {
	case "opened":
		p.Bridge.Opened(m.ID)
	case "data":
		if d, err := base64.StdEncoding.DecodeString(m.Data); err == nil {
			p.Bridge.Received(m.ID, d)
		}
	case "sent":
		p.Bridge.Sent(m.ID, m.Seq)
	case "closed":
		if m.Unable {
			p.Bridge.Unable(m.ID, m.Failure)
		} else {
			p.Bridge.Closed(m.ID, m.Failure)
		}
	case "none":
		p.Bridge.None(m.ID, m.Text)
	case "note":
		p.Bridge.Note(m.ID, m.Text)
	}
}
