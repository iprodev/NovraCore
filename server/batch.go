// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
)

// Many users changed at once. A panel that keeps thousands of users on a
// server in line with its customers, or adds hundreds at a time, would
// otherwise write the file once for each: the changes of one batch are
// made on the file together, and it is written once. Each change is
// checked on its own; one that cannot be made is said in its result, and
// the others are made.

// MaxBatch is the most changes a batch may hold.
const MaxBatch = 20000

// BatchRequest holds the changes of a batch: the users to add, those to
// change, and the names of those to remove, made in that order.
type BatchRequest struct {
	Add    []NewUserRequest `json:"add,omitempty"`
	Change []BatchChange    `json:"change,omitempty"`
	Delete []string         `json:"delete,omitempty"`
}

// BatchChange is one user's change in a batch.
type BatchChange struct {
	Name string `json:"name"`
	ChangeUserRequest
}

// BatchResult is how one change of a batch went: the user as they are
// after it (without their link), or why it was not made.
type BatchResult struct {
	Op    string    `json:"op"` // add, change, delete
	Name  string    `json:"name"`
	OK    bool      `json:"ok"`
	Error string    `json:"error,omitempty"`
	User  *UserView `json:"user,omitempty"`
}

// errNothingMade ends a batch whose every change was turned down: the
// file is not written.
var errNothingMade = errors.New("nothing to write")

// Batch makes the changes of req and writes the file once.
func (s *Server) Batch(req BatchRequest) ([]BatchResult, error) {
	if n := len(req.Add) + len(req.Change) + len(req.Delete); n > MaxBatch {
		return nil, badRequest("a batch holds at most %d changes, not %d", MaxBatch, n)
	}
	results := make([]BatchResult, 0, len(req.Add)+len(req.Change)+len(req.Delete))
	// The users to add are made first, outside the file's turn: each has
	// its key made or checked.
	added := make([]*User, len(req.Add))
	for i, r := range req.Add {
		u, err := s.newUser(r)
		if err != nil {
			results = append(results, BatchResult{Op: "add", Name: r.Name, Error: err.Error()})
			continue
		}
		added[i] = &u
		results = append(results, BatchResult{Op: "add", Name: u.Name})
	}
	var reset []string
	made := 0
	_, err := s.change(func(f *File) error {
		names := make(map[string]int, len(f.Users)+len(req.Add))
		keys := make(map[[32]byte]string, len(f.Users)+len(req.Add))
		for i, u := range f.Users {
			names[u.Name] = i
			if pub, err := publicKeyOf(u.Key); err == nil {
				keys[pub] = u.Name
			}
		}
		// takeKey says whether name may have key: no one else has it.
		takeKey := func(name, key string) error {
			pub, err := publicKeyOf(key)
			if err != nil {
				return err
			}
			if other, ok := keys[pub]; ok && other != name {
				return fmt.Errorf("user %q has this key", other)
			}
			keys[pub] = name
			return nil
		}
		for i, u := range added {
			if u == nil {
				continue
			}
			r := &results[i]
			if _, ok := names[u.Name]; ok {
				r.Error = fmt.Sprintf("there is a user %q already", u.Name)
				continue
			}
			if err := takeKey(u.Name, u.Key); err != nil {
				r.Error = err.Error()
				continue
			}
			names[u.Name] = len(f.Users)
			f.Users = append(f.Users, *u)
			r.OK = true
			made++
		}
		for _, c := range req.Change {
			r := BatchResult{Op: "change", Name: c.Name}
			i, ok := names[c.Name]
			switch {
			case !ok:
				r.Error = notFound(c.Name).Error()
			case c.AddDays < 0 || (c.AddDays > 0 && c.Expires != nil):
				r.Error = "give add_days or expires, not both, and add_days not below zero"
			default:
				u := f.Users[i]
				before := u.Key
				if err := ChangeUser(&u, c.ChangeUserRequest, s.now()); err != nil {
					r.Error = err.Error()
					break
				}
				if u.Key != before {
					if err := takeKey(u.Name, u.Key); err != nil {
						r.Error = err.Error()
						break
					}
				}
				f.Users[i] = u
				r.OK = true
				made++
				if c.Reset {
					reset = append(reset, c.Name)
				}
			}
			results = append(results, r)
		}
		gone := map[string]bool{}
		for _, name := range req.Delete {
			r := BatchResult{Op: "delete", Name: name}
			if _, ok := names[name]; !ok || gone[name] {
				r.Error = notFound(name).Error()
			} else {
				gone[name] = true
				r.OK = true
				made++
			}
			results = append(results, r)
		}
		if len(gone) > 0 {
			f.Users = slices.DeleteFunc(f.Users, func(u User) bool { return gone[u.Name] })
		}
		if made == 0 {
			return errNothingMade
		}
		return nil
	})
	if err != nil && !errors.Is(err, errNothingMade) {
		return nil, err
	}
	for _, name := range reset {
		s.book.reset(name)
	}
	if made > 0 {
		views := map[string]UserView{}
		for _, v := range s.Users() {
			views[v.Name] = v
		}
		for i := range results {
			if v, ok := views[results[i].Name]; ok && results[i].OK && results[i].Op != "delete" {
				results[i].User = &v
			}
		}
		s.log.Info("users changed at once", "changes", made, "turned down", len(results)-made)
	}
	return results, nil
}

func (s *Server) apiBatch(w http.ResponseWriter, r *http.Request) {
	var req BatchRequest
	if err := decode(r, &req); err != nil {
		reply(w, nil, err)
		return
	}
	results, err := s.Batch(req)
	reply(w, map[string]any{"results": results}, err)
}
