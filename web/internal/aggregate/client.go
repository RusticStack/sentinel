// Package aggregate answers the interface's page aggregates: one request from a page becomes several reads of the
// controller's API. It holds no state and no secret. Who may read what is decided by the controller, which sees the
// caller's own session on every read.
package aggregate

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookie = "__Host-sentinel_session"

	// The whole aggregate and each read in it.
	totalTimeout = 12 * time.Second
	readTimeout  = 8 * time.Second

	// The controller answers with 8 handlers and serves 64 connections. All aggregates together stay well below.
	readsAtOnce = 8

	maxBody = 4 << 20
)

// Fault is a read that failed, in the shape of the interface's `Fault` type.
type Fault struct {
	Status  int    `json:"status"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Part is one read's answer or its failure, in the shape of the interface's `Loaded` type.
type Part[T any] struct {
	OK    bool   `json:"ok"`
	Value T      `json:"value"`
	Error *Fault `json:"error,omitzero"`
}

// Raw is the controller's JSON, passed on as it came.
type Raw = Part[jsontext.Value]

// Server aggregates over one controller.
type Server struct {
	controller string
	// The header the operator's reverse proxy names the browser in; empty when none is trusted.
	clientHeader string
	http         *http.Client
	slots        chan struct{}
}

// Default reads the same settings as the rest of the interface.
var Default = sync.OnceValue(func() *Server {
	controller := os.Getenv("SENTINEL_API")
	if controller == "" {
		controller = "http://127.0.0.1:7080"
	}
	return New(controller, os.Getenv("SENTINEL_CLIENT_IP_HEADER"))
})

// New returns a server that reads the controller at the given origin.
func New(controller, clientHeader string) *Server {
	return &Server{
		controller:   strings.TrimSuffix(controller, "/"),
		clientHeader: clientHeader,
		slots:        make(chan struct{}, readsAtOnce),
		http: &http.Client{
			Timeout: readTimeout,
			Transport: &http.Transport{
				// No Proxy: a session never leaves for a proxy that happens to be in the environment.
				DialContext:         (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
				MaxConnsPerHost:     readsAtOnce,
				MaxIdleConnsPerHost: readsAtOnce,
				// Below the controller's own 15 s, so a reused connection is one it still holds.
				IdleConnTimeout: 10 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// reader makes reads on behalf of one caller.
type reader struct {
	*Server
	ctx     context.Context
	session string
	address string
}

func (s *Server) reader(ctx context.Context, r *http.Request) (*reader, *Fault) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil || cookie.Value == "" {
		return nil, &Fault{http.StatusUnauthorized, "unauthenticated", "Sign in to read this."}
	}
	return &reader{Server: s, ctx: ctx, session: cookie.Value, address: s.address(r)}, nil
}

// address is the browser's address as the operator's proxy wrote it: the last entry of the one trusted header.
// Everything before it is the client's own claim.
func (s *Server) address(r *http.Request) string {
	if s.clientHeader == "" {
		return ""
	}
	entries := strings.Split(strings.Join(r.Header.Values(s.clientHeader), ","), ",")
	last := strings.Trim(strings.TrimSpace(entries[len(entries)-1]), "[]")
	if _, err := netip.ParseAddr(last); err != nil {
		return ""
	}
	return last
}

var unreadable = &Fault{http.StatusBadGateway, "unexpected", "The controller's answer could not be read."}

// get reads one path into the parts of it that are asked for, or as it came into a `jsontext.Value`.
func get[T any](r *reader, path string) (T, *Fault) {
	var value, none T
	if fault := r.into(path, &value); fault != nil {
		return none, fault
	}
	return value, nil
}

// into is get for a value that is there already.
func (r *reader) into(path string, value any) *Fault {
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	case <-r.ctx.Done():
		return unreachable(r.ctx.Err())
	}
	request, err := http.NewRequestWithContext(r.ctx, http.MethodGet, r.controller+path, nil)
	if err != nil {
		return unreachable(err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cookie", sessionCookie+"="+r.session)
	if r.address != "" {
		request.Header.Set("X-Forwarded-For", r.address)
	}
	response, err := r.http.Do(request)
	if err != nil {
		return unreachable(err)
	}
	defer response.Body.Close()
	body := http.MaxBytesReader(nil, response.Body, maxBody)
	if response.StatusCode != http.StatusOK {
		var said Fault
		if json.UnmarshalRead(body, &said) != nil || said.Code == "" {
			said.Code, said.Message = "unexpected", fmt.Sprintf("The controller answered with status %d.", response.StatusCode)
		}
		said.Status = response.StatusCode
		return &said
	}
	if err := json.UnmarshalRead(body, value); err != nil {
		var broken net.Error
		switch {
		case errors.As(err, new(*http.MaxBytesError)):
			return &Fault{http.StatusBadGateway, "too_large", "The controller's answer is too large to show here."}
		case errors.As(err, &broken), r.ctx.Err() != nil:
			return unreachable(err)
		}
		return unreadable
	}
	return nil
}

func part[T any](r *reader, path string) Part[T] {
	value, fault := get[T](r, path)
	return Part[T]{OK: fault == nil, Value: value, Error: fault}
}

func (r *reader) raw(path string) Raw { return part[jsontext.Value](r, path) }

func unreachable(err error) *Fault {
	var timeout net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout() {
		return &Fault{0, "unreachable", "The controller took too long to answer."}
	}
	return &Fault{0, "unreachable", "The controller did not answer."}
}

func (s *Server) answer(w http.ResponseWriter, r *http.Request, build func(*reader) (any, *Fault)) {
	ctx, cancel := context.WithTimeout(r.Context(), totalTimeout)
	defer cancel()
	header := w.Header()
	header.Set("Content-Type", "application/json")
	// Personal data: never in a shared cache.
	header.Set("Cache-Control", "private, no-store")

	var body any
	reader, fault := s.reader(ctx, r)
	if fault == nil {
		body, fault = build(reader)
	}
	if fault != nil {
		status := fault.Status
		if status < 400 {
			status = http.StatusBadGateway
		}
		w.WriteHeader(status)
		body = map[string]string{"code": fault.Code, "message": fault.Message}
	}
	// A failure here means the caller has gone; there is nobody left to tell.
	_ = json.MarshalWrite(w, body)
}

func segment(name string) string { return url.PathEscape(name) }
