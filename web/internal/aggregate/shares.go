package aggregate

import (
	"context"
	"sync"
)

// shares are slots that all sessions use. A slot is held as long as the controller takes to answer what its session
// asked, so no session takes the last: there is always one that only another can have.
type shares struct {
	slots chan struct{}
	mu    sync.Mutex
	// One entry per session that holds or waits for a slot.
	sessions map[string]*share
}

type share struct {
	slots chan struct{}
	users int
}

func newShares(slots int) *shares {
	return &shares{slots: make(chan struct{}, slots), sessions: map[string]*share{}}
}

// take waits for a slot and returns what gives it back.
func (s *shares) take(ctx context.Context, session string) (func(), error) {
	s.mu.Lock()
	own := s.sessions[session]
	if own == nil {
		own = &share{slots: make(chan struct{}, cap(s.slots)-1)}
		s.sessions[session] = own
	}
	own.users++
	s.mu.Unlock()
	leave := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if own.users--; own.users == 0 {
			delete(s.sessions, session)
		}
	}
	// The session's own limit first: what waits there stands in nobody else's way.
	select {
	case own.slots <- struct{}{}:
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
	select {
	case s.slots <- struct{}{}:
	case <-ctx.Done():
		<-own.slots
		leave()
		return nil, ctx.Err()
	}
	return func() {
		<-s.slots
		<-own.slots
		leave()
	}, nil
}
