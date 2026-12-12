// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"github.com/iprodev/novracore/internal/engine"
)

// ErrNoEngine is returned by Dial when nothing answers on the socket.
var ErrNoEngine = errors.New("control: no engine is running")

// Client is a connection to the control API. Its methods may be called
// from any goroutine.
type Client struct {
	conn   net.Conn
	next   atomic.Uint64
	write  sync.Mutex
	mu     sync.Mutex
	calls  map[uint64]chan response
	events chan engine.Update
	done   chan struct{}
	err    error
}

// Dial connects to the engine whose control socket is at path.
func Dial(ctx context.Context, path string) (*Client, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("%w on %s (%v)", ErrNoEngine, path, err)
	}
	c := &Client{conn: conn, calls: map[uint64]chan response{}, events: make(chan engine.Update, 64), done: make(chan struct{})}
	go c.read()
	return c, nil
}

// Close ends the connection.
func (c *Client) Close() error { return c.conn.Close() }

// read hands every message to whoever waits for it.
func (c *Client) read() {
	lines := bufio.NewScanner(c.conn)
	lines.Buffer(make([]byte, 0, 64<<10), maxMessage)
	for lines.Scan() {
		var message struct {
			ID     *uint64         `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
			Result json.RawMessage `json:"result"`
			Error  *Error          `json:"error"`
		}
		if json.Unmarshal(lines.Bytes(), &message) != nil {
			continue
		}
		if message.Method == NotificationEvent {
			var u engine.Update
			if json.Unmarshal(message.Params, &u) == nil {
				if u.Status != nil {
					restore(u.Status)
				}
				select {
				case c.events <- u:
				case <-c.done:
				}
			}
			continue
		}
		if message.ID == nil {
			continue
		}
		c.mu.Lock()
		waiting := c.calls[*message.ID]
		delete(c.calls, *message.ID)
		c.mu.Unlock()
		if waiting != nil {
			waiting <- response{Result: message.Result, Error: message.Error}
		}
	}
	c.mu.Lock()
	c.err = lines.Err()
	if c.err == nil {
		c.err = errors.New("control: the engine closed the connection")
	}
	c.mu.Unlock()
	close(c.done)
	close(c.events)
}

// Call calls a method and decodes its result into result, which may be
// nil. An error the API answered with is an *Error.
func (c *Client) Call(ctx context.Context, method string, params, result any) error {
	id := c.next.Add(1)
	raw, err := json.Marshal(struct {
		Version string `json:"jsonrpc"`
		ID      uint64 `json:"id"`
		Method  string `json:"method"`
		Params  any    `json:"params,omitempty"`
	}{"2.0", id, method, params})
	if err != nil {
		return err
	}
	answer := make(chan response, 1)
	c.mu.Lock()
	c.calls[id] = answer
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.calls, id)
		c.mu.Unlock()
	}()
	c.write.Lock()
	_, err = c.conn.Write(append(raw, '\n'))
	c.write.Unlock()
	if err != nil {
		return err
	}
	var resp response
	select {
	case resp = <-answer:
	case <-c.done:
		// The answer may have come just before the end: it is the
		// answer, as an engine that refuses says why and closes.
		select {
		case resp = <-answer:
		default:
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.err
		}
	case <-ctx.Done():
		return ctx.Err()
	}
	if resp.Error != nil {
		return resp.Error
	}
	if result == nil {
		return nil
	}
	got, _ := resp.Result.(json.RawMessage)
	return json.Unmarshal(got, result)
}

// Subscribe asks for the engine's updates, which Events then delivers,
// and returns the engine's status at that moment.
func (c *Client) Subscribe(ctx context.Context) (StatusResult, error) {
	var status StatusResult
	err := c.Call(ctx, MethodSubscribe, nil, &status)
	restore(&status.Status)
	return status, err
}

// Events delivers the updates of a subscription. It is closed when the
// connection ends.
func (c *Client) Events() <-chan engine.Update { return c.events }

// Status asks for the engine's status.
func (c *Client) Status(ctx context.Context) (StatusResult, error) {
	var status StatusResult
	err := c.Call(ctx, MethodStatus, nil, &status)
	restore(&status.Status)
	return status, err
}

// restore fills in the state of a status that came over the wire, where
// it travels by name.
func restore(s *engine.Status) {
	for state := engine.StateIdle; state <= engine.StateFailed; state++ {
		if state.String() == s.StateName {
			s.State = state
		}
	}
}
